package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"crypto-project/internal/block"
	"crypto-project/internal/protocol"

	"github.com/mattn/go-sqlite3"
)

const schema = `
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY,
	login TEXT NOT NULL UNIQUE,
	salt BLOB NOT NULL CHECK(length(salt)=16),
	password_hash BLOB NOT NULL CHECK(length(password_hash)=32),
	memory_kib INTEGER NOT NULL,
	iterations INTEGER NOT NULL,
	lanes INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	token_hash BLOB PRIMARY KEY CHECK(length(token_hash)=32),
	owner INTEGER NOT NULL REFERENCES users(id),
	expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_by_owner ON sessions(owner, expires);
CREATE INDEX IF NOT EXISTS sessions_by_expiry ON sessions(expires);
CREATE TABLE IF NOT EXISTS files (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	owner INTEGER NOT NULL REFERENCES users(id),
	id TEXT NOT NULL CHECK(length(id)=32),
	name TEXT NOT NULL,
	size INTEGER NOT NULL CHECK(size>=0),
	plain_size INTEGER NOT NULL CHECK(plain_size>=0),
	algorithm INTEGER NOT NULL CHECK(algorithm IN (1, 2)),
	state TEXT NOT NULL CHECK(state IN ('uploading','ready','deleting','deleted')),
	deleted_until INTEGER NOT NULL DEFAULT 0,
	UNIQUE(owner, id)
);
CREATE INDEX IF NOT EXISTS files_by_owner ON files(owner, state, seq);
CREATE INDEX IF NOT EXISTS files_by_state ON files(state, deleted_until);
PRAGMA user_version = 1;
`

var (
	errConflict = errors.New("идентификатор уже используется")
	errQuota    = errors.New("исчерпана квота хранилища")
)

type fileRow struct {
	seq, owner int64
	file       protocol.File
	algorithm  block.Algorithm
	state      string
}

func (f fileRow) diskName() string { return strconv.FormatInt(f.owner, 10) + "-" + f.file.ID }

func (f fileRow) view() protocol.File {
	view := f.file
	view.Path = "/" + f.file.ID + "/" + f.file.Name
	view.Algorithm = f.algorithm.String()
	return view
}

func openDatabase(ctx context.Context, dir string) (*sql.DB, error) {
	if info, err := os.Lstat(filepath.Join(dir, "index.sqlite")); err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("index.sqlite должен быть обычным файлом")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	database := url.URL{Scheme: "file", Path: filepath.ToSlash(filepath.Join(dir, "index.sqlite"))}
	query := database.Query()
	query.Set("_busy_timeout", "1500")
	query.Set("_journal_mode", "WAL")
	query.Set("_synchronous", "FULL")
	query.Set("_foreign_keys", "on")
	query.Set("_txlock", "immediate")
	database.RawQuery = query.Encode()
	db, err := sql.Open("sqlite3", database.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		db.Close()
		return nil, err
	}
	if version > 1 {
		db.Close()
		return nil, fmt.Errorf("неподдерживаемая версия БД %d", version)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		db.Close()
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		tx.Rollback()
		db.Close()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func uniqueError(err error) bool {
	var e sqlite3.Error
	return errors.As(err, &e) && (e.ExtendedCode == sqlite3.ErrConstraintUnique || e.ExtendedCode == sqlite3.ErrConstraintPrimaryKey)
}

const fileColumns = "seq, owner, id, name, size, plain_size, algorithm, state"

type scanner interface {
	Scan(...any) error
}

func scanFile(row scanner) (fileRow, error) {
	var f fileRow
	err := row.Scan(&f.seq, &f.owner, &f.file.ID, &f.file.Name, &f.file.Size, &f.file.PlainSize, &f.algorithm, &f.state)
	return f, err
}

func (s *Server) file(ctx context.Context, owner int64, id string) (fileRow, error) {
	return scanFile(s.db.QueryRowContext(ctx, "SELECT "+fileColumns+" FROM files WHERE owner=? AND id=?", owner, id))
}

func (s *Server) reserve(ctx context.Context, f fileRow) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var count int
	var ownerBytes, totalBytes int64
	err = tx.QueryRowContext(ctx, `
SELECT count(*),
       coalesce(sum(CASE WHEN state!='deleted' AND owner=? THEN size ELSE 0 END), 0),
       coalesce(sum(CASE WHEN state!='deleted' THEN size ELSE 0 END), 0)
FROM files`, f.owner).Scan(&count, &ownerBytes, &totalBytes)
	if err != nil {
		return err
	}
	if count >= 20000 || ownerBytes > s.cfg.QuotaPerUser-f.file.Size || totalBytes > s.cfg.TotalQuota-f.file.Size {
		return errQuota
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM files WHERE owner=?", f.owner).Scan(&count); err != nil {
		return err
	}
	if count >= 500 {
		return errQuota
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO files(owner,id,name,size,plain_size,algorithm,state)
VALUES(?,?,?,?,?,?,'uploading')`, f.owner, f.file.ID, f.file.Name, f.file.Size, f.file.PlainSize, f.algorithm)
	if uniqueError(err) {
		return errConflict
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) setState(ctx context.Context, f fileRow, current, next string, until int64) error {
	result, err := s.db.ExecContext(ctx, "UPDATE files SET state=?,deleted_until=? WHERE owner=? AND id=? AND state=?",
		next, until, f.owner, f.file.ID, current)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return errConflict
	}
	return err
}

func (s *Server) cleanupRow(ctx context.Context, f fileRow) error {
	if _, valid := protocol.ParseID(f.file.ID); !valid || f.owner <= 0 {
		return errors.New("недопустимый идентификатор в БД")
	}
	name := f.diskName()
	if err := s.removeObject(name + ".part"); err != nil {
		return err
	}
	if err := s.removeObject(name + ".bin"); err != nil {
		return err
	}
	if err := syncDirectory(s.objectDir); err != nil {
		return err
	}
	if f.state == "uploading" {
		_, err := s.db.ExecContext(ctx, "DELETE FROM files WHERE owner=? AND id=? AND state='uploading'", f.owner, f.file.ID)
		return err
	}
	return s.setState(ctx, f, "deleting", "deleted", time.Now().Add(time.Hour).Unix())
}

func (s *Server) removeObject(name string) error {
	if err := s.objects.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Server) recoverPending(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, "SELECT "+fileColumns+" FROM files WHERE state IN ('uploading','deleting')")
	if err != nil {
		return err
	}
	var pending []fileRow
	for rows.Next() {
		f, err := scanFile(rows)
		if err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, f)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range pending {
		release, ok := s.operations.take(f.diskName(), true)
		if !ok {
			continue
		}
		// The row could have finished between SELECT and acquisition.
		current, err := s.file(ctx, f.owner, f.file.ID)
		if err == nil && (current.state == "uploading" || current.state == "deleting") {
			err = s.cleanupRow(ctx, current)
		}
		release()
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	now := time.Now().Unix()
	if _, err = s.db.ExecContext(ctx, "DELETE FROM files WHERE state='deleted' AND deleted_until<=?", now); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires<=?", now)
	return err
}

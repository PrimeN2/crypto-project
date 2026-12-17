// Package server implements the authenticated file service and its storage.
package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"crypto-project/internal/container"
)

const MiB = 1 << 20

type Config struct {
	DataDir       string
	MaxFile       int64
	QuotaPerUser  int64
	TotalQuota    int64
	Transfers     int
	Idle          time.Duration
	TransferLimit time.Duration
}

func DefaultConfig(data string) Config {
	return Config{
		DataDir: data, MaxFile: 256 * MiB, QuotaPerUser: 1024 * MiB, TotalQuota: 8192 * MiB,
		Transfers: 4, Idle: 15 * time.Second, TransferLimit: 10 * time.Minute,
	}
}

type Server struct {
	cfg         Config
	db          *sql.DB
	objects     *os.Root
	objectDir   *os.File
	objectPath  string
	lock        *os.File
	mux         *http.ServeMux
	log         *slog.Logger
	requests    chan struct{}
	transfers   chan struct{}
	hashing     chan struct{}
	operations  operations
	authLimit   authLimit
	requestID   atomic.Uint64
	stop        context.CancelFunc
	maintenance chan struct{}
}

func Open(cfg Config, logger *slog.Logger) (*Server, error) {
	if cfg.DataDir == "" || cfg.MaxFile < 0 || cfg.MaxFile > container.MaxPlainSize ||
		cfg.QuotaPerUser < cfg.MaxFile+container.Overhead || cfg.TotalQuota < cfg.QuotaPerUser ||
		cfg.Transfers < 1 || cfg.Transfers > 64 || cfg.Idle <= 0 || cfg.TransferLimit < cfg.Idle {
		return nil, errors.New("некорректные лимиты сервера")
	}
	if logger == nil {
		logger = slog.Default()
	}
	dir, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, log: logger, mux: http.NewServeMux(),
		requests: make(chan struct{}, 64), transfers: make(chan struct{}, cfg.Transfers),
		hashing: make(chan struct{}, 2),
	}
	if err := s.openStorage(dir); err != nil {
		s.Close()
		return nil, err
	}
	s.routes()
	ctx, cancel := context.WithCancel(context.Background())
	s.stop, s.maintenance = cancel, make(chan struct{})
	go s.maintain(ctx)
	return s, nil
}

func ensurePrivateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s должен быть обычным каталогом", path)
	}
	return checkPrivatePermissions(path, info)
}

func (s *Server) openStorage(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	s.lock, err = root.OpenFile(".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err := lockFile(s.lock); err != nil {
		return fmt.Errorf("каталог данных уже занят или не поддерживает блокировку: %w", err)
	}
	objects := filepath.Join(dir, "objects")
	if err := ensurePrivateDir(objects); err != nil {
		return err
	}
	s.objects, err = root.OpenRoot("objects")
	if err != nil {
		return err
	}
	s.objectDir, err = s.objects.Open(".")
	if err != nil {
		return err
	}
	s.objectPath = objects
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s.db, err = openDatabase(ctx, dir)
	if err != nil {
		return err
	}
	return s.recoverPending(ctx)
}

// Close is called after the HTTP server has drained its active requests.
func (s *Server) Close() error {
	if s.stop != nil {
		s.stop()
		<-s.maintenance
	}
	var errs []error
	if s.db != nil {
		errs = append(errs, s.db.Close())
	}
	if s.objectDir != nil {
		errs = append(errs, s.objectDir.Close())
	}
	if s.objects != nil {
		errs = append(errs, s.objects.Close())
	}
	if s.lock != nil {
		errs = append(errs, s.lock.Close())
	}
	return errors.Join(errs...)
}

func (s *Server) maintain(ctx context.Context) {
	defer close(s.maintenance)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			op, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := s.recoverPending(op)
			cancel()
			if err != nil && ctx.Err() == nil {
				s.log.Error("очистка хранилища", "error", err)
			}
		}
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Request-ID", strconv.FormatUint(s.requestID.Add(1), 10))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !takeSlot(s.requests) {
		busy(w)
		return
	}
	defer func() { <-s.requests }()
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.TransferLimit)
	defer cancel()
	s.mux.ServeHTTP(w, r.WithContext(ctx))
}

func takeSlot(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}

type operations struct {
	mu   sync.Mutex
	held map[string]int // -1 for a writer, otherwise the number of readers
}

func (o *operations) take(key string, write bool) (func(), bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := o.held[key]
	if n == -1 || write && n > 0 {
		return nil, false
	}
	if o.held == nil {
		o.held = make(map[string]int)
	}
	if write {
		o.held[key] = -1
	} else {
		o.held[key] = n + 1
	}
	return func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.held[key] > 1 {
			o.held[key]--
		} else {
			delete(o.held, key)
		}
	}, true
}

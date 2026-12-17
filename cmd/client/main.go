package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"crypto-project/internal/block"
	"crypto-project/internal/client"
	"crypto-project/internal/protocol"
)

const menu = `
1  Регистрация         2  Вход              3  Список файлов
4  Загрузка            5  Скачивание        6  Удаление
7  Состояние задачи    8  Отмена задачи     9  Выйти из аккаунта
0  Закрыть программу  ?  Показать меню
`

var errInputRead = errors.New("не удалось прочитать ввод")

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, cleanError(err))
		os.Exit(1)
	}
}

func run() error {
	address := flag.String("server", "http://"+protocol.DefaultAddress, "адрес сервера")
	ca := flag.String("ca", "", "PEM-файл доверенного сертификата")
	limit := flag.Int64("max-file", 256<<20, "максимальный исходный размер в байтах")
	flag.Parse()
	api, err := client.New(*address, *ca, *limit)
	if err != nil {
		return err
	}
	defer api.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ui := &console{api: api, reader: bufio.NewReaderSize(os.Stdin, 4096)}
	return ui.run(ctx)
}

type console struct {
	api    *client.Client
	reader *bufio.Reader

	output sync.Mutex
	mu     sync.Mutex
	job    *job
	cursor string
}

type job struct {
	name   string
	phase  string
	done   int64
	total  int64
	cancel context.CancelFunc
	ended  chan struct{}
}

func (c *console) print(format string, a ...any) {
	c.output.Lock()
	defer c.output.Unlock()
	fmt.Printf(format, a...)
}

func (c *console) prompt() string {
	return c.api.ActiveLogin() + "> "
}

func (c *console) run(ctx context.Context) error {
	c.print("Файловое хранилище RC6 и Twofish\n%s", menu)
	defer c.stopJob()
	for {
		input, err := c.ask(ctx, c.prompt(), false)
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			switch choice := strings.TrimSpace(input); choice {
			case "0":
				return nil
			case "?":
				c.print("%s", menu)
			case "7":
				c.status()
			case "8":
				c.cancelJob()
			case "1", "2", "3", "4", "5", "6", "9":
				if c.active() {
					c.print("Дождитесь задачи или отмените её командой 8. Состояние доступно по команде 7.\n")
					continue
				}
				err = c.action(ctx, choice)
			case "":
			default:
				c.print("Введите номер из меню или ? для подсказки.\n")
			}
		}
		switch {
		case errors.Is(err, io.EOF), ctx.Err() != nil:
			return nil
		case errors.Is(err, errInputRead):
			return err
		case err != nil:
			c.print("%s\n", cleanError(err))
		}
	}
}

func (c *console) action(ctx context.Context, choice string) error {
	switch choice {
	case "1", "2":
		login, err := c.ask(ctx, "Логин: ", false)
		if err != nil {
			return err
		}
		password, err := c.ask(ctx, "Пароль: ", true)
		if err != nil {
			return err
		}
		credentials := protocol.Credentials{Login: strings.TrimSpace(login), Password: password}
		if choice == "1" {
			c.start(ctx, "Регистрация", func(ctx context.Context, _ client.Progress) (string, error) {
				return "Аккаунт создан. Войдите командой 2.", c.api.Register(ctx, credentials)
			})
		} else {
			c.start(ctx, "Вход", func(ctx context.Context, _ client.Progress) (string, error) {
				err := c.api.Login(ctx, credentials)
				if err == nil {
					c.mu.Lock()
					c.cursor = ""
					c.mu.Unlock()
				}
				return "Вход выполнен.", err
			})
		}
	case "9":
		if !c.api.SignedIn() {
			return errors.New("вход в аккаунт не выполнен")
		}
		c.mu.Lock()
		c.cursor = ""
		c.mu.Unlock()
		c.start(ctx, "Выход", func(ctx context.Context, _ client.Progress) (string, error) {
			if err := c.api.SignOut(ctx); err != nil {
				return "", fmt.Errorf("локальный сеанс закрыт, отзыв токена на сервере не подтверждён. %s", cleanError(err))
			}
			return "Сеанс завершён. Токен отозван.", nil
		})
	default:
		if !c.api.SignedIn() {
			return errors.New("сначала войдите командой 2")
		}
		switch choice {
		case "3":
			return c.list(ctx)
		case "4":
			return c.upload(ctx)
		case "5":
			return c.download(ctx)
		case "6":
			return c.delete(ctx)
		}
	}
	return nil
}

func (c *console) list(ctx context.Context) error {
	c.mu.Lock()
	next := c.cursor
	c.mu.Unlock()
	after := ""
	if next != "" {
		answer, err := c.ask(ctx, "Enter — следующая страница, 1 — первая: ", false)
		if err != nil {
			return err
		}
		if strings.TrimSpace(answer) == "" {
			after = next
		}
	}
	c.start(ctx, "Список", func(ctx context.Context, _ client.Progress) (string, error) {
		page, err := c.api.List(ctx, after)
		if err != nil {
			return "", err
		}
		c.mu.Lock()
		c.cursor = page.Next
		c.mu.Unlock()
		if len(page.Files) == 0 {
			return "Файлов пока нет.", nil
		}
		var out strings.Builder
		for _, file := range page.Files {
			fmt.Fprintf(&out, "%s  %d байт на сервере  %d байт исходник  %s\n",
				file.Path, file.Size, file.PlainSize, file.Algorithm)
		}
		if page.Next != "" {
			out.WriteString("Команда 3 открывает следующую страницу.\n")
		}
		return strings.TrimSuffix(out.String(), "\n"), nil
	})
	return nil
}

func (c *console) upload(ctx context.Context) error {
	path, err := c.ask(ctx, "Путь к исходному файлу: ", false)
	if err != nil {
		return err
	}
	if strings.TrimSpace(path) == "" {
		return errors.New("введите путь")
	}
	answer, err := c.ask(ctx, "Алгоритм (1 — RC6, 2 — Twofish): ", false)
	if err != nil {
		return err
	}
	var alg block.Algorithm
	switch strings.TrimSpace(answer) {
	case "1":
		alg = block.RC6
	case "2":
		alg = block.Twofish
	default:
		return errors.New("выберите алгоритм 1 или 2")
	}
	answer, err = c.ask(ctx, "Ключ HEX (32, 48 или 64 символа). Enter — создать и показать ключ: ", true)
	if err != nil {
		return err
	}
	var key []byte
	if answer == "" {
		choice, err := c.ask(ctx, "Размер ключа: 1 — 128 бит, 2 — 192 бита, 3 — 256 бит (Enter — 256 бит): ", false)
		if err != nil {
			return err
		}
		var size int
		switch strings.TrimSpace(choice) {
		case "1":
			size = 16
		case "2":
			size = 24
		case "3", "":
			size = 32
		default:
			return errors.New("выберите размер ключа 1, 2 или 3")
		}
		key = make([]byte, size)
		rand.Read(key)
		c.print("Ключ файла. Сохраните его для скачивания: %X\n", key)
	} else {
		key, err = decodeKey(answer)
		if err != nil {
			return err
		}
	}
	c.start(ctx, "Загрузка", func(ctx context.Context, p client.Progress) (string, error) {
		defer clear(key)
		file, err := c.api.Upload(ctx, path, alg, key, p)
		return fmt.Sprintf("Загружен %s (%d байт на сервере).", file.Path, file.Size), err
	})
	return nil
}

func (c *console) download(ctx context.Context) error {
	id, err := c.askID(ctx)
	if err != nil {
		return err
	}
	path, err := c.ask(ctx, "Путь с именем нового файла (например, result.txt): ", false)
	if err != nil {
		return err
	}
	if strings.TrimSpace(path) == "" {
		return errors.New("введите путь")
	}
	answer, err := c.ask(ctx, "Ключ HEX: ", true)
	if err != nil {
		return err
	}
	key, err := decodeKey(answer)
	if err != nil {
		return err
	}
	c.start(ctx, "Скачивание", func(ctx context.Context, p client.Progress) (string, error) {
		defer clear(key)
		return fmt.Sprintf("Файл сохранён в %q.", path), c.api.Download(ctx, id, path, key, p)
	})
	return nil
}

func (c *console) delete(ctx context.Context) error {
	id, err := c.askID(ctx)
	if err != nil {
		return err
	}
	answer, err := c.ask(ctx, "Удалить файл с сервера? Введите да для подтверждения: ", false)
	if err != nil {
		return err
	}
	if strings.ToLower(strings.TrimSpace(answer)) != "да" {
		return nil
	}
	c.start(ctx, "Удаление", func(ctx context.Context, _ client.Progress) (string, error) {
		return "Файл удалён.", c.api.Delete(ctx, id)
	})
	return nil
}

func (c *console) askID(ctx context.Context) (string, error) {
	line, err := c.ask(ctx, "ID или путь из списка файлов: ", false)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(line)
	if strings.HasPrefix(id, "/") {
		id, _, _ = strings.Cut(strings.TrimPrefix(id, "/"), "/")
	}
	if _, ok := protocol.ParseID(id); !ok {
		return "", errors.New("скопируйте ID файла или его путь из списка")
	}
	return id, nil
}

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if !block.ValidKeySize(len(s)/2) || len(s)%2 != 0 {
		return nil, errors.New("ключ HEX должен содержать 32, 48 или 64 символа")
	}
	key, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("ключ HEX содержит символы вне диапазона 0–9, A–F")
	}
	return key, nil
}

func cleanError(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "Операция отменена."
	case errors.Is(err, context.DeadlineExceeded):
		return "Время ожидания истекло."
	default:
		return strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
				return ' '
			}
			return r
		}, err.Error())
	}
}

func (c *console) active() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.job != nil
}

func (c *console) start(ctx context.Context, name string, work func(context.Context, client.Progress) (string, error)) {
	jobCtx, cancel := context.WithCancel(ctx)
	j := &job{name: name, cancel: cancel, ended: make(chan struct{}), total: -1}
	c.mu.Lock()
	c.job = j
	c.mu.Unlock()
	c.print("%s выполняется. Команда 7 показывает состояние, 8 отменяет задачу.\n", name)
	go func() {
		defer close(j.ended)
		defer cancel()
		message, err := work(jobCtx, func(phase string, done, total int64) {
			c.mu.Lock()
			j.phase, j.done, j.total = phase, done, total
			c.mu.Unlock()
		})
		c.mu.Lock()
		c.job = nil
		if err != nil {
			c.print("\n%s. %s\n%s", name, cleanError(err), c.prompt())
		} else {
			c.print("\n%s\n%s", message, c.prompt())
		}
		c.mu.Unlock()
	}()
}

func (c *console) status() {
	c.mu.Lock()
	j := c.job
	if j == nil {
		c.mu.Unlock()
		c.print("Активных задач нет.\n")
		return
	}
	phase, done, total := j.phase, j.done, j.total
	if phase == "" {
		phase = j.name
	}
	c.mu.Unlock()
	if total >= 0 {
		c.print("%s — %d из %d байт.\n", phase, done, total)
	} else {
		c.print("%s выполняется.\n", phase)
	}
}

func (c *console) cancelJob() {
	c.mu.Lock()
	j := c.job
	c.mu.Unlock()
	if j == nil {
		c.print("Активных задач нет.\n")
		return
	}
	j.cancel()
}

func (c *console) stopJob() {
	c.mu.Lock()
	j := c.job
	c.mu.Unlock()
	if j != nil {
		j.cancel()
		select {
		case <-j.ended:
		case <-time.After(5 * time.Second):
		}
	}
}

func (c *console) ask(ctx context.Context, label string, secret bool) (string, error) {
	if secret {
		restore, err := hideEcho(os.Stdin)
		if err != nil {
			return "", fmt.Errorf("не удалось скрыть ввод: %w", err)
		}
		defer func() {
			restore()
			c.print("\n")
		}()
	}
	c.print("%s", label)
	type input struct {
		value string
		err   error
	}
	result := make(chan input, 1)
	go func() {
		line, err := c.reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = c.reader.ReadSlice('\n')
			}
			if err == nil || errors.Is(err, io.EOF) {
				result <- input{err: errors.New("строка слишком длинная")}
			} else {
				result <- input{err: fmt.Errorf("%w: %w", errInputRead, err)}
			}
			return
		}
		if errors.Is(err, io.EOF) {
			if len(line) > 0 {
				err = nil
			}
		} else if err != nil {
			err = fmt.Errorf("%w: %w", errInputRead, err)
		}
		result <- input{value: strings.TrimRight(string(line), "\r\n"), err: err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case i := <-result:
		return i.value, i.err
	}
}

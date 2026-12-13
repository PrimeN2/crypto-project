package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"crypto-project/internal/protocol"
	"crypto-project/internal/server"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	cfg := server.DefaultConfig("data")
	addr := flag.String("listen", protocol.DefaultAddress, "адрес и порт сервера")
	cert := flag.String("tls-cert", "", "PEM-файл сертификата")
	key := flag.String("tls-key", "", "PEM-файл закрытого ключа TLS")
	flag.StringVar(&cfg.DataDir, "data", cfg.DataDir, "закрытый каталог данных")
	flag.Int64Var(&cfg.MaxFile, "max-file", cfg.MaxFile, "максимальный исходный размер в байтах")
	flag.Int64Var(&cfg.QuotaPerUser, "user-quota", cfg.QuotaPerUser, "квота пользователя в байтах")
	flag.Int64Var(&cfg.TotalQuota, "total-quota", cfg.TotalQuota, "общая квота в байтах")
	flag.IntVar(&cfg.Transfers, "transfers", cfg.Transfers, "одновременные передачи")
	flag.Parse()

	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		return fmt.Errorf("адрес сервера: %w", err)
	}
	tls := *cert != "" && *key != ""
	if (*cert == "") != (*key == "") {
		return errors.New("укажите оба параметра TLS, -tls-cert и -tls-key")
	}
	if host == "localhost" {
		_, port, _ := net.SplitHostPort(*addr)
		host = "127.0.0.1"
		*addr = net.JoinHostPort(host, port)
	}
	if !tls && !net.ParseIP(host).IsLoopback() {
		return errors.New("для сетевого адреса укажите сертификат и ключ TLS")
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("не удалось открыть порт: %w", err)
	}
	limited := &limitListener{Listener: listener, slots: make(chan struct{}, 96), done: make(chan struct{})}
	defer limited.Close()

	service, err := server.Open(cfg, slog.Default())
	if err != nil {
		return fmt.Errorf("не удалось открыть хранилище: %w", err)
	}
	defer service.Close()
	httpServer := &http.Server{
		Handler: service, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
		ReadTimeout: cfg.Idle, WriteTimeout: cfg.TransferLimit + cfg.Idle, MaxHeaderBytes: 16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	served := make(chan error, 1)
	go func() {
		if tls {
			served <- httpServer.ServeTLS(limited, *cert, *key)
		} else {
			served <- httpServer.Serve(limited)
		}
	}()
	fmt.Printf("Сервер слушает %s\n", listener.Addr())
	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdown); err != nil {
			httpServer.Close()
			return fmt.Errorf("передачи остановлены при завершении сервера: %w", err)
		}
		<-served
	}
	return nil
}

type limitListener struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitedConn{Conn: conn, slots: l.slots}, nil
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitedConn struct {
	net.Conn
	slots chan struct{}
	once  sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.slots })
	return err
}

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/EkaRahadi/rbac-service/config"
	"github.com/EkaRahadi/rbac-service/internal/api"
	_ "github.com/EkaRahadi/rbac-service/docs"
	"github.com/EkaRahadi/rbac-service/internal/check"
	"github.com/EkaRahadi/rbac-service/internal/db"
	"github.com/EkaRahadi/rbac-service/internal/jwt"
	"github.com/EkaRahadi/rbac-service/internal/permissions"
	"github.com/EkaRahadi/rbac-service/internal/roles"
	"github.com/EkaRahadi/rbac-service/migrations"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

// @title           RBAC Service API
// @version         1.0.0
// @description     Pure authorization microservice. Validates RS256 JWTs issued by an external user_service and resolves permissions per (resource, action) pair. Owns roles and permissions only — no user accounts.
// @termsOfService  N/A

// @contact.name   Eka Rahadi
// @contact.url    https://github.com/EkaRahadi/rbac-service

// @license.name  MIT
// @license.url   https://opensource.org/licenses/MIT

// @host      localhost:8080
// @BasePath  /api/v1

// @securityDefinitions.apikey BearerAuth
// @in                          header
// @name                        Authorization
// @description                 RS256 JWT issued by user_service. Format: Bearer <token>
func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	cfg, err := config.Load()
	if err != nil {
		fatal("config", err)
	}

	validator, err := jwt.NewValidator(cfg.JWTPublicKeyPath)
	if err != nil {
		fatal("jwt validator", err)
	}

	database, err := db.New(cfg)
	if err != nil {
		fatal("db connect", err)
	}
	defer database.Close()

	if err := runMigrations(cfg); err != nil {
		fatal("migrations", err)
	}

	rolesRepo := roles.NewRepository(database.Pool)
	permsRepo := permissions.NewRepository(database.Pool)

	rolesSvc := roles.NewService(rolesRepo)
	permsSvc := permissions.NewService(permsRepo)

	rolesHandler := roles.NewHandler(rolesSvc)
	permsHandler := permissions.NewHandler(permsSvc)
	checkHandler := check.NewHandler(permsSvc, rolesSvc, database)

	handler := api.New(validator, permsSvc, rolesHandler, permsHandler, checkHandler)

	srv := &http.Server{
		Addr:              ":" + cfg.ServerPort,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	serverErr := make(chan error, 1)
	go func() {
		slog.Info("server starting", "port", cfg.ServerPort, "env", cfg.AppEnv)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-stop:
		slog.Info("shutdown signal received", "signal", sig.String())
	case err := <-serverErr:
		slog.Error("server error", "err", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		slog.Error("graceful shutdown failed", "err", err)
	}
	slog.Info("server stopped")
}

func runMigrations(cfg *config.Config) error {
	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return fmt.Errorf("iofs source: %w", err)
	}
	dsn := fmt.Sprintf(
		"postgres://%s:%s@%s:%s/%s?sslmode=%s",
		cfg.DBUser, cfg.DBPassword, cfg.DBHost, cfg.DBPort, cfg.DBName, cfg.DBSSLMode,
	)
	m, err := migrate.NewWithSourceInstance("iofs", src, dsn)
	if err != nil {
		return fmt.Errorf("migrate init: %w", err)
	}
	defer m.Close()

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("migrate up: %w", err)
	}
	slog.Info("migrations applied")
	return nil
}

func fatal(stage string, err error) {
	slog.Error("startup failed", "stage", stage, "err", err)
	os.Exit(1)
}

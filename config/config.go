package config

import (
	"fmt"

	"github.com/spf13/viper"
)

type Config struct {
	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string
	DBSSLMode  string

	// RS256 public key only — private key is owned exclusively by user_service
	JWTPublicKeyPath string

	ServerPort string
	AppEnv     string

	// Optional. If set, scripts/seed.go pre-assigns the super-admin role to this user_id.
	// Leave empty in production once a real admin is bootstrapped.
	SeedAdminUserID string
}

func Load() (*Config, error) {
	viper.SetConfigFile(".env")
	viper.SetConfigType("env")
	viper.AutomaticEnv()

	viper.SetDefault("SERVER_PORT", "8080")
	viper.SetDefault("APP_ENV", "development")

	_ = viper.ReadInConfig() // ok if .env is absent — env vars still work

	cfg := &Config{
		DBHost:           viper.GetString("DB_HOST"),
		DBPort:           viper.GetString("DB_PORT"),
		DBUser:           viper.GetString("DB_USER"),
		DBPassword:       viper.GetString("DB_PASSWORD"),
		DBName:           viper.GetString("DB_NAME"),
		DBSSLMode:        viper.GetString("DB_SSL_MODE"),
		JWTPublicKeyPath: viper.GetString("JWT_PUBLIC_KEY_PATH"),
		ServerPort:       viper.GetString("SERVER_PORT"),
		AppEnv:           viper.GetString("APP_ENV"),
		SeedAdminUserID:  viper.GetString("SEED_ADMIN_USER_ID"),
	}

	if cfg.DBHost == "" || cfg.DBUser == "" || cfg.DBName == "" {
		return nil, fmt.Errorf("missing required DB config (DB_HOST, DB_USER, DB_NAME)")
	}

	return cfg, nil
}

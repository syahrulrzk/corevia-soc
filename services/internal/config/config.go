// Package config membaca konfigurasi dari environment.
package config

import (
	"log"
	"os"
)

const (
	TopicRaw = "events.raw"
	TopicDLQ = "events.dlq"
)

func Must(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("environment %s belum diisi", name)
	}
	return v
}

func Or(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

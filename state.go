package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"time"

	_ "modernc.org/sqlite"
)

type state struct {
	Cloudflare   cloudflareSettings `json:"cloudflare"`
	Nodes        []node             `json:"nodes"`
	Certificates []certificate      `json:"certificates"`
	Jobs         []job              `json:"jobs"`
}

type cloudflareSettings struct {
	Zone    string `json:"zone"`
	Timeout int    `json:"timeout"`
}

type node struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Host        string     `json:"host"`
	Port        int        `json:"port"`
	Username    string     `json:"username"`
	Directory   string     `json:"directory"`
	Mode        string     `json:"mode"`
	Fingerprint string     `json:"fingerprint"`
	Enabled     bool       `json:"enabled"`
	Check       *nodeCheck `json:"check,omitempty"`
}

type nodeCheck struct {
	OK      bool      `json:"ok"`
	At      time.Time `json:"at"`
	Message string    `json:"message"`
}

type certificate struct {
	ID         string    `json:"id"`
	Domain     string    `json:"domain"`
	Names      []string  `json:"names"`
	Renew      bool      `json:"renew"`
	Targets    []string  `json:"targets"`
	Versions   []version `json:"versions"`
	RetryAfter time.Time `json:"retryAfter,omitempty"`
}

type version struct {
	Number    int       `json:"version"`
	Event     string    `json:"event"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	Results   []result  `json:"results"`
	RenewAt   time.Time `json:"renewAt,omitempty"`
}

type result struct {
	NodeID  string `json:"node"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Mode    string `json:"mode"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
}

type job struct {
	ID            string    `json:"id"`
	Kind          string    `json:"kind"`
	Status        string    `json:"status"`
	Message       string    `json:"message"`
	CertificateID string    `json:"certificateId,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
}

func openStore(path string) (*sql.DB, state, error) {
	s := state{Cloudflare: cloudflareSettings{Timeout: 120}, Nodes: []node{}, Certificates: []certificate{}, Jobs: []job{}}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, s, err
	}
	if err := file.Close(); err != nil {
		return nil, s, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, s, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id = 1), value BLOB NOT NULL)"); err != nil {
		db.Close()
		return nil, s, err
	}
	var data []byte
	err = db.QueryRow("SELECT value FROM state WHERE id = 1").Scan(&data)
	if err == nil {
		err = json.Unmarshal(data, &s)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		db.Close()
		return nil, s, err
	}
	for i := range s.Jobs {
		if s.Jobs[i].Status == "running" {
			s.Jobs[i].Status, s.Jobs[i].Message = "failed", "服务重启，任务中断，可重新执行"
		}
	}
	for i := range s.Certificates {
		for j := range s.Certificates[i].Versions {
			for k := range s.Certificates[i].Versions[j].Results {
				item := &s.Certificates[i].Versions[j].Results[k]
				if item.Status == "pending" {
					item.Status, item.Detail = "failed", "服务重启，分发结果待确认"
				}
			}
		}
	}
	if err := writeState(db, s); err != nil {
		db.Close()
		return nil, s, err
	}
	return db, s, nil
}

func writeState(db *sql.DB, s state) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = db.Exec("INSERT INTO state(id, value) VALUES(1, ?) ON CONFLICT(id) DO UPDATE SET value = excluded.value", data)
	return err
}

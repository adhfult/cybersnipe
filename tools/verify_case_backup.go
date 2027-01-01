// Standalone verification of a portable case backup. Never reads a workspace,
// imports application code, writes files, or prints project contents.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
	"unicode"
	"unicode/utf8"
)

type fields struct {
	Title    *string `json:"title"`
	Scope    *string `json:"scope"`
	Expected *string `json:"expected"`
	Observed *string `json:"observed"`
	Impact   *string `json:"impact"`
}

type comparison struct {
	Time   string `json:"time"`
	Fields fields `json:"fields"`
}

type entry struct {
	Fields  fields        `json:"fields"`
	Tags    *[]*string    `json:"tags"`
	Notes   *string       `json:"notes"`
	History *[]comparison `json:"history"`
}

type project struct {
	Format string  `json:"format"`
	Cases  []entry `json:"cases"`
}

func plain(v *string, limit int, multiline bool) bool {
	if v == nil || utf8.RuneCountInString(*v) > limit {
		return false
	}
	for _, r := range *v {
		if !unicode.IsPrint(r) && !(multiline && r == '\n') {
			return false
		}
	}
	return true
}

func valid(f fields) bool {
	return plain(f.Title, 100, false) && *f.Title != "" &&
		plain(f.Scope, 100, false) && *f.Scope != "" &&
		plain(f.Expected, 4096, true) && *f.Expected != "" &&
		plain(f.Observed, 4096, true) && plain(f.Impact, 4096, true)
}

func read(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, errors.New("invalid input")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.New("input changed")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != before.Size() {
		return nil, errors.New("incomplete read")
	}
	return data, nil
}

func verify(path, expected string) error {
	want, err := hex.DecodeString(expected)
	if err != nil || len(want) != sha256.Size {
		return errors.New("supply a separately retained SHA-256 digest")
	}
	data, err := read(path, 8*1024*1024)
	if err != nil {
		return errors.New("cannot read a regular project up to 8 MiB")
	}
	sum := sha256.Sum256(data)
	side, err := read(path+".sha256", 65)
	if err != nil || !bytes.Equal(want, sum[:]) || string(side) != hex.EncodeToString(sum[:])+"\n" {
		return errors.New("project, sibling checksum and trusted digest must all agree")
	}

	var p project
	invalid := errors.New("unsupported project structure")
	if json.Unmarshal(data, &p, json.RejectUnknownMembers(true)) != nil ||
		p.Format != "cybersnipe-project-1" || len(p.Cases) < 1 || len(p.Cases) > 200 {
		return invalid
	}
	count := 0
	for _, e := range p.Cases {
		if !valid(e.Fields) || !plain(e.Notes, 1000, true) || e.Tags == nil ||
			len(*e.Tags) > 12 || e.History == nil || len(*e.History) > 20 {
			return invalid
		}
		for _, tag := range *e.Tags {
			if !plain(tag, 32, false) {
				return invalid
			}
		}
		for _, row := range *e.History {
			if _, err := time.Parse(time.RFC3339Nano, row.Time); err != nil || !valid(row.Fields) {
				return invalid
			}
			count++
		}
	}
	fmt.Printf("Digest and project structure verified. Cases %d. Comparisons %d.\n", len(p.Cases), count)
	return nil
}

func main() {
	expected := flag.String("expect", "", "trusted SHA-256 saved separately at backup time")
	flag.Parse()
	if flag.NArg() != 1 || *expected == "" {
		fmt.Fprintln(os.Stderr, "Usage: check-backup -expect SHA256 BACKUP.json")
		os.Exit(2)
	}
	if err := verify(flag.Arg(0), *expected); err != nil {
		fmt.Fprintln(os.Stderr, "Check failed.", err)
		os.Exit(1)
	}
}

package main

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/google/uuid"
)

const (
	storeDirPerm  = 0o750
	storeFilePerm = 0o640
	emlExt        = ".eml"
)

var (
	idEncoding = base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)

	errInvalidID = errors.New("invalid message id")
	errNotFound  = errors.New("message not found")
)

type Store struct {
	dir     string
	root    *os.Root
	version atomic.Uint64
}

func NewStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, storeDirPerm); err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}

	return &Store{
		dir:  dir,
		root: root,
	}, nil
}

func (s *Store) Dir() string {
	return s.dir
}

func (s *Store) Version() uint64 {
	return s.version.Load()
}

func (s *Store) Close() error {
	return s.root.Close()
}

func (s *Store) NewID() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}

	b, err := id.MarshalBinary()
	if err != nil {
		return "", err
	}

	return idEncoding.EncodeToString(b), nil
}

func (s *Store) Save(id string, data []byte) error {
	if !validID(id) {
		return errInvalidID
	}

	filename := id + emlExt
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}

	tmpName := fmt.Sprintf(".tmp-%s-%s", filename, hex.EncodeToString(suffix[:]))
	f, err := s.root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, storeFilePerm)
	if err != nil {
		return err
	}

	closed := false
	cleanup := func() {
		if !closed {
			_ = f.Close()
			closed = true
		}
		_ = s.root.Remove(tmpName)
	}

	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}

	if err := f.Close(); err != nil {
		closed = true
		cleanup()
		return err
	}
	closed = true

	if err := s.root.Rename(tmpName, filename); err != nil {
		cleanup()
		return err
	}

	s.version.Add(1)
	return nil
}

func (s *Store) List() ([]Message, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}

	msgs := make([]Message, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, emlExt) {
			continue
		}

		id := strings.TrimSuffix(name, emlExt)
		if !validID(id) {
			continue
		}

		msg, err := s.Get(id)
		if err != nil {
			if errors.Is(err, errNotFound) {
				continue
			}
			return nil, err
		}

		msgs = append(msgs, msg)
	}

	sort.Slice(msgs, func(i, j int) bool {
		return msgs[i].ID > msgs[j].ID
	})

	return msgs, nil
}

func (s *Store) Get(id string) (Message, error) {
	if !validID(id) {
		return Message{}, errInvalidID
	}

	filename := id + emlExt
	info, err := s.root.Stat(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Message{}, errNotFound
		}
		return Message{}, err
	}
	if info.IsDir() {
		return Message{}, errNotFound
	}

	data, err := s.root.ReadFile(filename)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Message{}, errNotFound
		}
		return Message{}, err
	}

	return parseEML(id, filename, info.ModTime(), data), nil
}

func (s *Store) Delete(id string) error {
	if !validID(id) {
		return errInvalidID
	}

	err := s.root.Remove(id + emlExt)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errNotFound
		}
		return err
	}

	s.version.Add(1)
	return nil
}

func (s *Store) Clear() (int, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, err
	}

	deleted := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, emlExt) {
			continue
		}

		if err := s.root.Remove(filepath.Base(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return deleted, err
		}
		deleted++
	}

	if deleted > 0 {
		s.version.Add(1)
	}

	return deleted, nil
}

func validID(id string) bool {
	if id == "" || id == "." || id == ".." || strings.HasPrefix(id, ".") {
		return false
	}

	return !strings.ContainsAny(id, "/\\\x00")
}

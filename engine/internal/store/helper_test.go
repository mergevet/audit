package store_test

import "os"

func osReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

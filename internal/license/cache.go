package license

import (
	"encoding/json"
	"os"
	"path/filepath"
)

type cacheFile struct {
	Token string `json:"token"`
}

// ReadToken loads the last signed token from the per-user cache.
func ReadToken() string {
	path, err := cachePath()
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var file cacheFile
	if json.Unmarshal(b, &file) != nil {
		return ""
	}
	return file.Token
}

// WriteToken stores a signed token. An empty token removes the cache.
func WriteToken(token string) error {
	path, err := cachePath()
	if err != nil {
		return err
	}
	if token == "" {
		err = os.Remove(path)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "license-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(cacheFile{Token: token})
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func cachePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "ROS Origin Portable", "license.json"), nil
}

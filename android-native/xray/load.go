package umirayxray

import (
	"errors"
	"os"
	"strings"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

func load(config, dir string, generation int64) (*core.Config, sessionPlan, error) {
	data, plan, err := prepare(config, dir, generation)
	if err != nil {
		return nil, plan, err
	}
	restore, err := setEnvironment(platform.AssetLocation, dir)
	if err != nil {
		return nil, plan, err
	}
	defer restore()
	// LoadConfig compiles the JSON without creating an instance or changing
	// the active logger or listeners. Construction and I/O belong to Start.
	compiled, err := core.LoadConfig("json", strings.NewReader(data))
	if err != nil {
		return nil, plan, errors.New("Xray configuration rejected")
	}
	return compiled, plan, nil
}

func setEnvironment(key, value string) (func(), error) {
	previous, exists := os.LookupEnv(key)
	if os.Setenv(key, value) != nil {
		return nil, errors.New("Xray environment setup failed")
	}
	return func() {
		if exists {
			_ = os.Setenv(key, previous)
		} else {
			_ = os.Unsetenv(key)
		}
	}, nil
}

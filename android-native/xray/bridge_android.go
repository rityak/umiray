//go:build android

package umirayxray

import (
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	corenet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

type Callbacks interface {
	Protect(fd int32) bool
	Owner(network, sourceIP string, sourcePort int32, destinationIP string, destinationPort int32) int32
}

type session struct {
	generation    int64
	instance      *core.Instance
	targets       map[string]string
	groupTags     map[string]string
	block         string
	callbacks     Callbacks
	restoreAssets func()
}

var (
	lifecycle      sync.Mutex
	current        *session
	activeCallback atomic.Pointer[session]
	hooks          = sync.OnceValue(registerHooks)
	errProtect     = errors.New("Xray socket protection failed")
)

func registerHooks() error {
	if err := internet.RegisterDialerController(protectSocket); err != nil {
		return errProtect
	}
	if err := internet.RegisterListenerController(protectSocket); err != nil {
		return errProtect
	}
	corenet.RegisterAndroidProcessFinder(func(network, sourceIP string, sourcePort uint16, destinationIP string, destinationPort uint16) (int, string, string, error) {
		uid := int32(-1)
		callbacks := activeCallback.Load()
		if callbacks != nil && (network == "tcp" || network == "udp") &&
			sourcePort != 0 && destinationPort != 0 && sourceIP != "" && destinationIP != "" {
			uid = max(-1, callbacks.callbacks.Owner(network, sourceIP, int32(sourcePort), destinationIP, int32(destinationPort)))
		}
		return int(uid), strconv.Itoa(int(uid)), "", nil
	})
	return nil
}

func protectSocket(_, _ string, conn syscall.RawConn) error {
	callbacks := activeCallback.Load()
	if callbacks == nil {
		return errProtect
	}
	var protected bool
	if err := conn.Control(func(fd uintptr) {
		protected = callbacks.callbacks.Protect(int32(fd))
	}); err != nil || !protected {
		return errProtect
	}
	return nil
}

func Validate(config, dir string) error {
	lifecycle.Lock()
	defer lifecycle.Unlock()

	_, _, err := load(config, dir, 0)
	return err
}

func Start(config, dir string, fd int32, generation int64, callbacks Callbacks) error {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if current != nil {
		return errors.New("Xray session already active")
	}
	if fd < 0 || generation <= 0 || callbacks == nil {
		return errors.New("invalid Xray session")
	}
	if err := hooks(); err != nil {
		return err
	}
	compiled, plan, err := load(config, dir, generation)
	if err != nil {
		return err
	}

	// Keep the assets directory for lazy reads during the session. TUN reads its
	// borrowed descriptor only while Start is on the stack.
	restoreAssets, err := setEnvironment(platform.AssetLocation, dir)
	if err != nil {
		return err
	}
	defer func() {
		if current == nil {
			restoreAssets()
		}
	}()
	restoreTun, err := setEnvironment(platform.TunFdKey, strconv.Itoa(int(fd)))
	if err != nil {
		return err
	}
	defer restoreTun()

	s := &session{
		generation:    generation,
		targets:       plan.targets,
		groupTags:     plan.groupTags,
		block:         plan.block,
		callbacks:     callbacks,
		restoreAssets: restoreAssets,
	}
	activeCallback.Store(s)
	defer func() {
		if current == nil {
			activeCallback.Store(nil)
		}
	}()
	instance, err := core.New(compiled)
	if err != nil {
		return errors.New("Xray initialization failed")
	}
	defer func() {
		if current == nil {
			_ = instance.Close()
		}
	}()
	// Traffic may already be queued on the TUN when Start returns. Managed
	// groups stay on the blackhole until the service sets their first target.
	for _, tag := range plan.groupTags {
		if instance.Router == nil || instance.Router.SetOverrideTarget(tag, plan.block) != nil {
			return errors.New("Xray Smart group initialization failed")
		}
	}
	if err := instance.Start(); err != nil {
		return errors.New("Xray start failed")
	}
	s.instance = instance
	current = s
	return nil
}

func Stop() error {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	if current == nil {
		return nil
	}
	activeCallback.Store(nil)
	err := current.instance.Close()
	current.restoreAssets()
	current = nil
	if err != nil {
		return errors.New("Xray stop failed")
	}
	return nil
}

func Running(generation int64) bool {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	return current != nil && current.generation == generation && current.instance.IsRunning()
}

func Selection(generation int64, group, expected, target string) (string, error) {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	s := current
	if s == nil || s.generation != generation || !s.instance.IsRunning() {
		return "", errors.New("inactive Xray session")
	}
	key := s.groupTags[group]
	if key == "" {
		return "", errors.New("unknown Xray group")
	}
	router := s.instance.Router
	read := func() (string, error) {
		value, err := router.GetOverrideTarget(key)
		if err != nil {
			return "", errors.New("Xray selection read failed")
		}
		if value == s.block {
			return "", nil
		}
		tag := "node_" + strings.TrimPrefix(value, sessionPrefix(generation)+"node.")
		if value == "" || s.targets[tag] != value {
			return "", errors.New("unexpected Xray selection")
		}
		return tag, nil
	}
	previous, err := read()
	if err != nil || target == "" {
		return previous, err
	}
	if previous != expected {
		return "", errors.New("stale Xray selection")
	}
	value := s.targets[target]
	if value == "" || s.instance.Outbound.GetHandler(value) == nil {
		return "", errors.New("invalid Xray target")
	}
	if err := router.SetOverrideTarget(key, value); err != nil {
		return "", errors.New("Xray selection failed")
	}
	return read()
}

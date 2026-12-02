//go:build linux

package egress

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

var (
	netnsChecked sync.Once
	netnsSupport bool
)

// NetnsSupported reports whether the current Linux kernel and user environment
// support unprivileged user namespaces, network namespaces, and --kill-child.
func NetnsSupported() bool {
	netnsChecked.Do(func() {
		cmd := exec.Command("unshare", "-Urn", "--kill-child", "--", "true")
		netnsSupport = cmd.Run() == nil
	})
	return netnsSupport
}

// NetnsPrefix returns the command prefix for unshare-based network namespace isolation.
// If socketPath is non-empty, a local bridge inside the namespace forwards proxy traffic
// to that Unix domain socket on the host.
func NetnsPrefix(socketPath string) []string {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	prefix := []string{
		"unshare", "-Urn", "--kill-child", "--",
		exe, "__netns_exec__",
		"-uid", strconv.Itoa(os.Getuid()),
		"-gid", strconv.Itoa(os.Getgid()),
	}
	if socketPath != "" {
		prefix = append(prefix, "-socket", socketPath)
	}
	prefix = append(prefix, "--")
	return prefix
}

func init() {
	if len(os.Args) > 1 && os.Args[1] == "__netns_exec__" {
		runNetnsWrapper()
	}
}

func parseNetnsArgs(args []string) (sockPath string, uid, gid int, childArgs []string) {
	uid = -1
	gid = -1
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-socket":
			if i+1 < len(args) {
				sockPath = args[i+1]
				i++
			}
		case "-uid":
			if i+1 < len(args) {
				if v, err := strconv.Atoi(args[i+1]); err == nil {
					uid = v
				}
				i++
			}
		case "-gid":
			if i+1 < len(args) {
				if v, err := strconv.Atoi(args[i+1]); err == nil {
					gid = v
				}
				i++
			}
		case "--":
			childArgs = args[i+1:]
			return sockPath, uid, gid, childArgs
		}
	}
	return sockPath, uid, gid, childArgs
}

func isInheritedPipeFD(fd int) bool {
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 || (flags&syscall.FD_CLOEXEC) != 0 {
		return false
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false
	}
	return (st.Mode & syscall.S_IFMT) == syscall.S_IFIFO
}

func bringUpLoopback() error {
	var ioctlErr error
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err == nil {
		var ifr struct {
			name  [16]byte
			flags int16
			_     [22]byte
		}
		copy(ifr.name[:], "lo")
		// Query existing flags first, then set IFF_UP | IFF_RUNNING.
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&ifr)))
		if errno == 0 {
			ifr.flags |= syscall.IFF_UP | syscall.IFF_RUNNING
			_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifr)))
		}
		syscall.Close(fd)
		if errno != 0 {
			ioctlErr = errno
		} else {
			return nil
		}
	} else {
		ioctlErr = err
	}
	if ipErr := exec.Command("ip", "link", "set", "lo", "up").Run(); ipErr == nil {
		return nil
	} else {
		return fmt.Errorf("ioctl(%v) and ip link(%v) failed", ioctlErr, ipErr)
	}
}

func requestedProxyListenAddr(childArgs []string) (argIdx int, listenAddr string) {
	argIdx = -1
	for i := 0; i < len(childArgs); i++ {
		arg := childArgs[i]
		if strings.HasPrefix(arg, "--proxy-server=") {
			raw := strings.TrimPrefix(arg, "--proxy-server=")
			if u, err := url.Parse(raw); err == nil && u.Host != "" {
				if _, port, err := net.SplitHostPort(u.Host); err == nil && port != "" && port != "0" {
					return i, u.Host
				}
			}
			return i, "127.0.0.1:0"
		}
		if arg == "--http-proxy" && i+1 < len(childArgs) {
			raw := childArgs[i+1]
			if u, err := url.Parse(raw); err == nil && u.Host != "" {
				if _, port, err := net.SplitHostPort(u.Host); err == nil && port != "" && port != "0" {
					return i + 1, u.Host
				}
			}
			return i + 1, "127.0.0.1:0"
		}
	}
	return -1, "127.0.0.1:0"
}

func rewriteProxyArgAt(childArgs []string, proxyIdx int, bridgeURL string) {
	if proxyIdx < 0 || proxyIdx >= len(childArgs) {
		return
	}
	if strings.HasPrefix(childArgs[proxyIdx], "--proxy-server=") {
		want := "--proxy-server=" + bridgeURL
		if childArgs[proxyIdx] != want {
			childArgs[proxyIdx] = want
		}
		return
	}
	if childArgs[proxyIdx] != bridgeURL {
		childArgs[proxyIdx] = bridgeURL
	}
}

func forwardBridgeConn(tcpConn net.Conn, sockPath string) {
	defer tcpConn.Close()
	uConn, err := net.Dial("unix", sockPath)
	if err != nil {
		return
	}
	defer uConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, copyErr := io.Copy(dst, src)
		if copyErr != nil {
			_ = dst.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go pipe(uConn, tcpConn)
	go pipe(tcpConn, uConn)
	wg.Wait()
}

func runNetnsWrapper() {
	// Capture inherited non-CLOEXEC CDP pipes BEFORE Go netpoll / net.Listen allocates low FDs (3/4).
	hasInheritedPipes := isInheritedPipeFD(3) && isInheritedPipeFD(4)

	sockPath, targetUID, targetGID, childArgs := parseNetnsArgs(os.Args[2:])
	if len(childArgs) == 0 {
		fmt.Fprintf(os.Stderr, "netns: missing child command after --\n")
		os.Exit(1)
	}

	if err := bringUpLoopback(); err != nil {
		fmt.Fprintf(os.Stderr, "netns: failed to bring up loopback: %v\n", err)
		os.Exit(1)
	}

	if sockPath != "" {
		proxyIdx, listenAddr := requestedProxyListenAddr(childArgs)
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "netns bridge: listen %s: %v\n", listenAddr, err)
			os.Exit(1)
		}
		defer ln.Close()
		bridgePort := ln.Addr().(*net.TCPAddr).Port

		go func() {
			for {
				tcpConn, err := ln.Accept()
				if err != nil {
					return
				}
				go forwardBridgeConn(tcpConn, sockPath)
			}
		}()

		rewriteProxyArgAt(childArgs, proxyIdx, fmt.Sprintf("http://127.0.0.1:%d", bridgePort))
	}

	cmd := exec.Command(childArgs[0], childArgs[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	sysAttr := &syscall.SysProcAttr{
		Pdeathsig: syscall.SIGKILL,
	}
	// Stage 2: drop out of root-mapped UID 0 into a nested unprivileged user
	// namespace matching the host UID/GID so Chromium does not reject UID 0
	// ("Running as root without --no-sandbox is not supported") while staying in
	// the isolated network namespace.
	if targetUID > 0 {
		if targetGID < 0 {
			targetGID = targetUID
		}
		sysAttr.Cloneflags = syscall.CLONE_NEWUSER
		sysAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: targetUID, HostID: 0, Size: 1}}
		sysAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: targetGID, HostID: 0, Size: 1}}
		sysAttr.GidMappingsEnableSetgroups = false
	}
	cmd.SysProcAttr = sysAttr

	// Pass down CDP pipe file descriptors (fd 3 and fd 4) only when truly inherited as pipes.
	var f3, f4 *os.File
	if hasInheritedPipes {
		f3 = os.NewFile(3, "cdp-in")
		f4 = os.NewFile(4, "cdp-out")
		cmd.ExtraFiles = []*os.File{f3, f4}
	}

	// Register signal notification before spawning child so early signals are buffered,
	// but start the forwarding goroutine only after cmd.Start sets cmd.Process (F-09).
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	if err := cmd.Start(); err != nil {
		signal.Stop(sigCh)
		if f3 != nil {
			_ = f3.Close()
		}
		if f4 != nil {
			_ = f4.Close()
		}
		fmt.Fprintf(os.Stderr, "netns: child start %s: %v\n", childArgs[0], err)
		os.Exit(1)
	}
	forwardChildSignals(sigCh, cmd.Process, os.Exit)
	// Close parent copies of pipe fds so pipe EOF propagates cleanly if child exits.
	if f3 != nil {
		_ = f3.Close()
	}
	if f4 != nil {
		_ = f4.Close()
	}

	waitErr := cmd.Wait()
	signal.Stop(sigCh)
	close(sigCh)
	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
	os.Exit(0)
}

func forwardChildSignals(sigCh <-chan os.Signal, proc *os.Process, exitFn func(int)) {
	go func() {
		sig, ok := <-sigCh
		if !ok {
			return
		}
		_ = sig
		if proc != nil {
			_ = proc.Kill()
		}
		if exitFn != nil {
			exitFn(1)
		}
	}()
}

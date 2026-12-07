// Warm Linux microVM transport. A run attaches no host directory unless
// the caller names the live workspace share (one virtio-fs device, writable
// by default or read-only when UKAI_VM_SHARE_RO=1 for --isolate), and no IP
// network unless UKAI_VM_GUEST_NAT=1 (the serve's --guest-nat). When
// UKAI_VM_PROXY_SOCKET is set in run mode, the host listens on vsock port
// 1025 and relays guest proxy streams directly to the macOS host proxy Unix
// socket without exposing any IP network to the guest. Bootstrap attaches NAT
// and never a share or proxy listener. The guest lease is driven by the
// calling process.
import Foundation
import Virtualization
import Darwin

private let proxyVsockPort: UInt32 = 1025
private let maxProxyRelays = 128

private func connectUnixSocket(path: String) -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return -1 }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(path.utf8)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    guard pathBytes.count < maxLen else {
        close(fd)
        return -1
    }
    withUnsafeMutableBytes(of: &addr.sun_path) { raw in
        for (index, byte) in pathBytes.enumerated() {
            raw[index] = byte
        }
        raw[pathBytes.count] = 0
    }
    let result = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    if result != 0 {
        close(fd)
        return -1
    }
    return fd
}

private func pumpBytes(from srcFd: Int32, to dstFd: Int32) {
    var buffer = [UInt8](repeating: 0, count: 16384)
    while true {
        let count = read(srcFd, &buffer, buffer.count)
        if count <= 0 {
            if count < 0 && errno == EINTR { continue }
            break
        }
        var offset = 0
        while offset < count {
            let written = buffer.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return write(dstFd, base.advanced(by: offset), count - offset)
            }
            if written <= 0 {
                if written < 0 && errno == EINTR { continue }
                return
            }
            offset += written
        }
    }
    _ = shutdown(dstFd, SHUT_WR)
}

final class ProxySocketDelegate: NSObject, VZVirtioSocketListenerDelegate {
    private let targetSocketPath: String
    private let lock = NSLock()
    private var activeRelays = 0

    init(targetSocketPath: String) {
        self.targetSocketPath = targetSocketPath
        super.init()
    }

    func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        lock.lock()
        if activeRelays >= maxProxyRelays {
            lock.unlock()
            return false
        }
        activeRelays += 1
        lock.unlock()

        let unixFd = connectUnixSocket(path: targetSocketPath)
        guard unixFd >= 0 else {
            lock.lock()
            activeRelays -= 1
            lock.unlock()
            return false
        }

        let vsockFd = connection.fileDescriptor
        let group = DispatchGroup()
        let queue = DispatchQueue.global(qos: .userInitiated)
        group.enter()
        queue.async {
            pumpBytes(from: vsockFd, to: unixFd)
            group.leave()
        }
        group.enter()
        queue.async {
            pumpBytes(from: unixFd, to: vsockFd)
            group.leave()
        }
        group.notify(queue: queue) {
            close(unixFd)
            connection.close()
            self.lock.lock()
            self.activeRelays -= 1
            self.lock.unlock()
        }
        return true
    }
}

func diskAttachment(url: URL, readOnly: Bool) throws -> VZDiskImageStorageDeviceAttachment {
    // Linux virtio disks need explicit host caching to avoid the corruption
    // addressed by https://github.com/apple/container/pull/1041.
    // Keep full guest-flush durability, including for the writable boot disk.
    try VZDiskImageStorageDeviceAttachment(url: url, readOnly: readOnly,
        cachingMode: .cached, synchronizationMode: .full)
}

func event(_ value: [String: Any]) {
    let data = try! JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
    FileHandle.standardOutput.write(data + Data([10]))
}

final class Runner: NSObject, VZVirtualMachineDelegate {
    var vm: VZVirtualMachine!
    var connection: VZVirtioSocketConnection?
    var proxyListener: VZVirtioSocketListener?
    var proxyDelegate: ProxySocketDelegate?
    var inputSource: DispatchSourceRead?
    var socketSource: DispatchSourceRead?
    var custodySource: DispatchSourceRead?
    var signals: [DispatchSourceSignal] = []
    var input = Data()
    var stopping = false
    var started = Date()
    let bootstrap: Bool
    let proxySocketPath: String?

    init(arguments: [String]) throws {
        // The optional final argument attaches the live workspace share
        // (J18 §6, K109): one writable virtio-fs directory device tagged so
        // the guest controller mounts it as the attempt workspace. Never
        // attached during bootstrap.
        let shareDir: String?
        if arguments.count == 7 && arguments[4] == "run" {
            shareDir = arguments[6]
        } else if arguments.count == 6 || (arguments.count == 5 && arguments[4] == "bootstrap") {
            shareDir = nil
        } else {
            throw NSError(domain: "Usage: vz DISK SEED NVRAM CONSOLE bootstrap|run [CUSTODY_FD] [SHARE_DIR]", code: 2)
        }
        bootstrap = arguments[4] == "bootstrap"
        proxySocketPath = bootstrap ? nil : ProcessInfo.processInfo.environment["UKAI_VM_PROXY_SOCKET"]
        super.init()
        let config = VZVirtualMachineConfiguration()
        config.cpuCount = 2
        config.memorySize = 2 * 1024 * 1024 * 1024
        let boot = VZEFIBootLoader()
        let nvram = URL(fileURLWithPath: arguments[2])
        boot.variableStore = try VZEFIVariableStore(creatingVariableStoreAt: nvram)
        config.bootLoader = boot
        config.storageDevices = try [arguments[0], arguments[1]].enumerated().map { index, path in
            VZVirtioBlockDeviceConfiguration(attachment: try diskAttachment(
                url: URL(fileURLWithPath: path), readOnly: index == 1))
        }
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        let console = VZVirtioConsoleDeviceSerialPortConfiguration()
        let output = open(arguments[3], O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard output >= 0 else { throw POSIXError(.EIO) }
        console.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: nil,
            fileHandleForWriting: FileHandle(fileDescriptor: output, closeOnDealloc: true))
        config.serialPorts = [console]
        if bootstrap || ProcessInfo.processInfo.environment["UKAI_VM_GUEST_NAT"] == "1" {
            // Bootstrap needs apt; run mode attaches NAT only when the
            // operator asked (J18 §6: the guest jail's network policy is
            // the gate, not the adapter). The egress measurements meant to
            // show that are being redone: the 2026-11-03 review found their
            // probe vacuous (C2). The environment crosses the custodian's
            // posix_spawn unchanged; the serve sets it from its flag only.
            let network = VZVirtioNetworkDeviceConfiguration()
            network.attachment = VZNATNetworkDeviceAttachment()
            config.networkDevices = [network]
        }
        if let share = shareDir {
            let shareReadOnly = ProcessInfo.processInfo.environment["UKAI_VM_SHARE_RO"] == "1"
            let directory = VZVirtioFileSystemDeviceConfiguration(tag: "workspace")
            directory.share = VZSingleDirectoryShare(
                directory: VZSharedDirectory(url: URL(fileURLWithPath: share), readOnly: shareReadOnly))
            config.directorySharingDevices = [directory]
        }
        try config.validate()
        vm = VZVirtualMachine(configuration: config)
        vm.delegate = self
        if arguments.count >= 6 && arguments[4] == "run" {
            guard let fd = Int32(arguments[5]), fd >= 3, fcntl(fd, F_GETFD) >= 0 else { throw POSIXError(.EBADF) }
            custodySource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
            custodySource!.setEventHandler { self.stop("custodian_lost") }
            custodySource!.resume()
        }
    }

    func stop(_ reason: String, code: Int32 = 125) {
        guard !stopping else { return }
        stopping = true
        event(["event": "stopping", "reason": reason])
        if vm.canStop {
            vm.stop { error in
                event(["event": "stopped", "error": error.map { String(describing: $0) } ?? ""])
                exit(error == nil ? code : 125)
            }
        } else { exit(code) }
    }

    func start() {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { exit(125) }
        let words = withUnsafeBytes(of: token) { Array($0.bindMemory(to: UInt32.self)) }
        event(["event": "owner", "pid": getpid(), "audit_token": words])
        for sig in [SIGINT, SIGTERM, SIGHUP] {
            signal(sig, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
            source.setEventHandler { self.stop("signal", code: 128 + sig) }
            source.resume()
            signals.append(source)
        }
        signal(SIGPIPE, SIG_IGN)
        inputSource = DispatchSource.makeReadSource(fileDescriptor: STDIN_FILENO, queue: .main)
        inputSource!.setEventHandler {
            var bytes = [UInt8](repeating: 0, count: 65536)
            let count = read(STDIN_FILENO, &bytes, bytes.count)
            guard count > 0 else { self.stop("caller_eof"); return }
            self.input.append(contentsOf: bytes.prefix(count))
            guard self.input.count <= 4 * 1024 * 1024 else { self.stop("input_limit"); return }
            while let newline = self.input.firstIndex(of: 10) {
                let line = self.input.prefix(upTo: newline)
                self.input.removeSubrange(...newline)
                guard let message = try? JSONSerialization.jsonObject(with: line) as? [String: Any],
                      let op = message["op"] as? String else { self.stop("bad_request"); return }
                if op == "stop" { self.stop("caller_stop", code: 0); return }
                guard op == "write", let encoded = message["data"] as? String,
                      let data = Data(base64Encoded: encoded), let conn = self.connection else {
                    self.stop("not_connected"); return
                }
                do { try FileHandle(fileDescriptor: conn.fileDescriptor, closeOnDealloc: false).write(contentsOf: data) }
                catch { self.stop("socket_write_failed"); return }
            }
        }
        inputSource!.resume()
        vm.start { result in
            switch result {
            case .failure(let error): event(["event": "error", "error": String(describing: error)]); exit(125)
            case .success:
                if let path = self.proxySocketPath, !path.isEmpty {
                    let device = self.vm.socketDevices[0] as! VZVirtioSocketDevice
                    let delegate = ProxySocketDelegate(targetSocketPath: path)
                    let listener = VZVirtioSocketListener()
                    listener.delegate = delegate
                    device.setSocketListener(listener, forPort: proxyVsockPort)
                    self.proxyDelegate = delegate
                    self.proxyListener = listener
                }
                event(["event": "booted", "pid": getpid(), "network": self.bootstrap])
                self.connect()
            }
        }
    }

    func connect() {
        guard !stopping else { return }
        guard Date().timeIntervalSince(started) < (bootstrap ? 600 : 120) else { stop("boot_timeout"); return }
        let device = vm.socketDevices[0] as! VZVirtioSocketDevice
        device.connect(toPort: 1024) { result in
            switch result {
            case .failure:
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { self.connect() }
            case .success(let conn):
                self.connection = conn
                event(["event": "connected"])
                self.socketSource = DispatchSource.makeReadSource(fileDescriptor: conn.fileDescriptor, queue: .main)
                self.socketSource!.setEventHandler {
                    var bytes = [UInt8](repeating: 0, count: 65536)
                    let count = read(conn.fileDescriptor, &bytes, bytes.count)
                    guard count > 0 else { self.stop("guest_eof"); return }
                    event(["event": "data", "data": Data(bytes.prefix(count)).base64EncodedString()])
                }
                self.socketSource!.resume()
            }
        }
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) { event(["event": "guest_stopped"]); exit(0) }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        event(["event": "error", "error": String(describing: error)]); exit(125)
    }
}

do {
    let runner = try Runner(arguments: Array(CommandLine.arguments.dropFirst()))
    runner.start()
    withExtendedLifetime(runner) { RunLoop.main.run() }
} catch { event(["event": "error", "error": String(describing: error)]); exit(125) }

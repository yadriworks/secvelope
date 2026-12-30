// SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
// SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
import AppKit
import Virtualization

// This executable runs on the host. Only a dedicated VM disk and an optional
// read-only installer image are attached. Never expose a host directory.
func stopWithError(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

// Read only the byte streams a person selected. Never copy a directory,
// original path, extended attributes, resource forks or Finder aliases.
struct ReadPolicy: Decodable {
    let maxFiles: Int
    let maxTotalBytes: Int
    let denyComponents: [String]
    let denyNameFragments: [String]
    let allowExtensions: [String]

    struct Document: Decodable {
        let policyId: String
        let version: Int
        let hostReads: ReadPolicy
    }
    enum Refusal: Error { case ineligible }

    static func load(_ url: URL) throws -> ReadPolicy {
        let document = try JSONDecoder().decode(Document.self, from: Data(contentsOf: url))
        guard document.policyId == "claude-desktop-privacy", document.version == 1 else { throw Refusal.ineligible }
        return document.hostReads
    }

    func eligible(_ file: URL, under root: URL) -> Bool {
        let path = file.pathComponents
        guard file.isFileURL, path.starts(with: root.pathComponents), path.count > root.pathComponents.count,
              allowExtensions.contains(file.pathExtension.lowercased()) else { return false }
        for piece in path.dropFirst(root.pathComponents.count) {
            let name = piece.precomposedStringWithCompatibilityMapping.lowercased()
            if name.hasPrefix(".") || denyComponents.contains(name) || name.contains(":") ||
                name.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) { return false }
        }
        let name = file.lastPathComponent.precomposedStringWithCompatibilityMapping.lowercased()
        return !denyNameFragments.contains(where: { name.contains($0) })
    }

    func snapshot(_ files: [URL], under root: URL, into destination: URL) throws {
        guard !files.isEmpty, files.count <= maxFiles else { throw Refusal.ineligible }
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        var budget = maxTotalBytes
        for file in files {
            guard eligible(file, under: root) else { throw Refusal.ineligible }
            let fd = open(file.path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { throw Refusal.ineligible }
            defer { close(fd) }
            var before = stat()
            var resolved = [CChar](repeating: 0, count: Int(MAXPATHLEN))
            guard fstat(fd, &before) == 0, (before.st_mode & S_IFMT) == S_IFREG,
                  before.st_nlink == 1, before.st_uid == getuid(), before.st_mode & 0o111 == 0,
                  before.st_size >= 0, before.st_size <= budget,
                  fcntl(fd, F_GETPATH, &resolved) == 0, String(cString: resolved) == file.path else {
                throw Refusal.ineligible
            }
            let metadata = try file.resourceValues(forKeys: [.isAliasFileKey, .isHiddenKey])
            guard metadata.isAliasFile == false, metadata.isHidden == false else { throw Refusal.ineligible }
            let bytes = try FileHandle(fileDescriptor: fd, closeOnDealloc: false)
                .read(upToCount: Int(before.st_size) + 1) ?? Data()
            var after = stat()
            guard bytes.count == before.st_size, fstat(fd, &after) == 0, after.st_nlink == 1,
                  before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
                  before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec else { throw Refusal.ineligible }
            try bytes.write(to: destination.appendingPathComponent(file.lastPathComponent), options: .withoutOverwriting)
            budget -= bytes.count
        }
    }

    func pick(online: Bool, destination: URL) throws {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        app.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.title = "Secvelope • Approve files for one Claude Desktop session"
        panel.message = "Every app inside this guest can read the selected copies until shutdown. " +
            (online ? "Online mode can send them to approved Claude services." : "This guest will be offline.")
        panel.prompt = online ? "Share with online guest" : "Share with offline guest"
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.resolvesAliases = false
        panel.canCreateDirectories = false
        guard panel.runModal() == .OK else { stopWithError("Selection cancelled. No guest started.") }
        try snapshot(panel.urls, under: FileManager.default.homeDirectoryForCurrentUser, into: destination)
    }

    func sample(in folder: URL, destination: URL) throws {
        let input = folder.appendingPathComponent("sample")
        let approved = input.appendingPathComponent("report.txt")
        let withheld = input.appendingPathComponent("payroll.txt")
        try FileManager.default.createDirectory(at: input, withIntermediateDirectories: false)
        try Data("approved sample\n".utf8).write(to: approved, options: .withoutOverwriting)
        try Data("withheld sample\n".utf8).write(to: withheld, options: .withoutOverwriting)
        try snapshot([approved], under: input, into: destination)
        try Data("later edit\n".utf8).write(to: approved)
        let copy = destination.appendingPathComponent("report.txt")
        guard try Data(contentsOf: copy) == Data("approved sample\n".utf8),
              try FileManager.default.contentsOfDirectory(atPath: destination.path) == ["report.txt"] else {
            throw Refusal.ineligible
        }
        let link = input.appendingPathComponent("link.txt")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: withheld)
        let alias = input.appendingPathComponent("hardlink.txt")
        try FileManager.default.linkItem(at: approved, to: alias)
        for (i, item) in [link, alias, input, withheld].enumerated() {
            do {
                try snapshot([item], under: i == 3 ? destination : input,
                             into: folder.appendingPathComponent("refuse-\(i)"))
                stopWithError("Invalid file passed eligibility checks.")
            } catch Refusal.ineligible {}
        }
        let fixture = folder.appendingPathComponent("base")
        let clone = folder.appendingPathComponent("disposable")
        for dir in [fixture, clone] { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false) }
        for name in ["Hardware", "Machine", "Resources", "Auxiliary", "Disk.img"] {
            try Data("base".utf8).write(to: fixture.appendingPathComponent(name), options: .withoutOverwriting)
        }
        try cloneSession(from: fixture, to: clone)
        try Data("guest".utf8).write(to: clone.appendingPathComponent("Disk.img"))
        guard try Data(contentsOf: fixture.appendingPathComponent("Disk.img")) == Data("base".utf8) else {
            throw Refusal.ineligible
        }
        for name in [".env.txt", "credentials.json", "Library/test.txt", "password.csv", "key.pem", ".ssh/file.txt"] {
            guard !eligible(input.appendingPathComponent(name), under: input) else { throw Refusal.ineligible }
        }
    }
}

// Hold the base VM lock for the entire session. Copy-on-write APFS clones
// prevent guest caches from persisting in the base disk after a file grant.
func cloneSession(from source: URL, to destination: URL) throws {
    for name in ["Hardware", "Machine", "Resources", "Auxiliary", "Disk.img"] {
        guard clonefile(source.appendingPathComponent(name).path, destination.appendingPathComponent(name).path,
                        UInt32(CLONE_NOFOLLOW_ANY)) == 0 else { throw ReadPolicy.Refusal.ineligible }
    }
}

final class Desktop: NSObject, NSApplicationDelegate, VZVirtualMachineDelegate, NSWindowDelegate {
    var directory: URL
    var vm: VZVirtualMachine!
    var window: NSWindow!
    var installer: VZMacOSInstaller?
    var network: Process?
    var progress: NSKeyValueObservation?
    var lock: Int32 = -1

    init(_ path: String) { directory = URL(fileURLWithPath: path, isDirectory: true) }
    func file(_ name: String) -> URL { directory.appendingPathComponent(name) }

    func exclusive() {
        lock = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else {
            stopWithError("Cannot lock VM. Check its location and close any other session.")
        }
    }

    // The guest must never inherit a general-purpose host data channel.
    func accepts(_ config: VZVirtualMachineConfiguration, media: URL?, link: FileHandle?) -> Bool {
        guard config.directorySharingDevices.isEmpty, config.socketDevices.isEmpty,
              config.consoleDevices.isEmpty, config.serialPorts.isEmpty, config.audioDevices.isEmpty,
              config.networkDevices.count == (link == nil ? 0 : 1),
              config.storageDevices.count == (media == nil ? 1 : 2),
              let disk = config.storageDevices.first?.attachment as? VZDiskImageStorageDeviceAttachment,
              disk.url == file("Disk.img") else { return false }
        if let link {
            guard let nic = config.networkDevices.first?.attachment as? VZFileHandleNetworkDeviceAttachment,
                  nic.fileHandle.fileDescriptor == link.fileDescriptor else { return false }
        }
        if let media {
            guard let installer = config.storageDevices.last?.attachment as? VZDiskImageStorageDeviceAttachment,
                  installer.url == media, installer.isReadOnly else { return false }
        }
        return true
    }

    func checkDevices() throws {
        // Only use dummy files in the launcher's temporary build directory.
        let app = file("Test.cdr")
        for url in [file("Disk.img"), app] {
            try Data(count: 1 << 20).write(to: url, options: .withoutOverwriting)
        }
        let config = VZVirtualMachineConfiguration()
        let disk = try VZDiskImageStorageDeviceAttachment(url: file("Disk.img"), readOnly: false)
        let media = try VZDiskImageStorageDeviceAttachment(url: app, readOnly: true)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk),
                                 VZUSBMassStorageDeviceConfiguration(attachment: media)]
        guard accepts(config, media: app, link: nil) else { stopWithError("Offline device check failed.") }
        config.directorySharingDevices = [VZVirtioFileSystemDeviceConfiguration(tag: "test")]
        guard !accepts(config, media: app, link: nil) else { stopWithError("Unexpected directory share.") }
        config.directorySharingDevices = []
        config.networkDevices = [VZVirtioNetworkDeviceConfiguration()]
        guard !accepts(config, media: app, link: nil) else { stopWithError("Unexpected network device.") }
    }

    func configuration(platform: VZMacPlatformConfiguration, cpu: Int, memory: UInt64,
                       media: URL?, link: FileHandle?) throws -> VZVirtualMachineConfiguration {
        let config = VZVirtualMachineConfiguration()
        config.platform = platform
        config.cpuCount = cpu
        config.memorySize = memory
        config.bootLoader = VZMacOSBootLoader()
        let display = VZMacGraphicsDeviceConfiguration()
        display.displays = [VZMacGraphicsDisplayConfiguration(widthInPixels: 1440, heightInPixels: 900, pixelsPerInch: 110)]
        config.graphicsDevices = [display]
        config.keyboards = [VZUSBKeyboardConfiguration()]
        config.pointingDevices = [VZUSBScreenCoordinatePointingDeviceConfiguration()]
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        let disk = try VZDiskImageStorageDeviceAttachment(url: file("Disk.img"), readOnly: false)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]
        if let media {
            let image = try VZDiskImageStorageDeviceAttachment(url: media, readOnly: true)
            config.storageDevices.append(VZUSBMassStorageDeviceConfiguration(attachment: image))
        }
        if let link {
            let nic = VZVirtioNetworkDeviceConfiguration()
            nic.macAddress = VZMACAddress(string: "02:53:56:00:00:02")!
            nic.attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: link)
            config.networkDevices = [nic]
        }
        guard accepts(config, media: media, link: link) else { stopWithError("Unexpected guest device or storage.") }
        try config.validate()
        return config
    }

    func install(_ url: URL) {
        exclusive()
        VZMacOSRestoreImage.load(from: url) { result in
            // Restore metadata may arrive on a background queue. VZ requires
            // installation and VM lifecycle calls on the VM's serial queue.
            DispatchQueue.main.async {
                do {
                    let image = try result.get()
                    guard let req = image.mostFeaturefulSupportedConfiguration, image.isSupported else {
                        stopWithError("This macOS restore image is incompatible with the host.")
                    }
                    let platform = VZMacPlatformConfiguration()
                    platform.hardwareModel = req.hardwareModel
                    platform.machineIdentifier = VZMacMachineIdentifier()
                    let cpu = max(req.minimumSupportedCPUCount, 4)
                    let memory = max(req.minimumSupportedMemorySize, 5 << 30)
                    let data: [String: Data] = ["Hardware": platform.hardwareModel.dataRepresentation,
                                                "Machine": platform.machineIdentifier.dataRepresentation,
                                                "Resources": try JSONEncoder().encode([UInt64(cpu), memory])]
                    for (name, bytes) in data { try bytes.write(to: self.file(name), options: .withoutOverwriting) }
                    platform.auxiliaryStorage = try VZMacAuxiliaryStorage(creatingStorageAt: self.file("Auxiliary"),
                                                                         hardwareModel: platform.hardwareModel, options: [])
                    let fd = open(self.file("Disk.img").path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
                    guard fd >= 0, ftruncate(fd, 48 << 30) == 0 else { stopWithError("Cannot create VM disk.") }
                    close(fd)
                    let config = try self.configuration(platform: platform, cpu: cpu, memory: memory, media: nil, link: nil)
                    self.vm = VZVirtualMachine(configuration: config)
                    let install = VZMacOSInstaller(virtualMachine: self.vm, restoringFromImageAt: url)
                    self.installer = install
                    self.progress = install.progress.observe(\.fractionCompleted, options: [.new]) { p, _ in
                        print("Installing macOS \(Int(p.fractionCompleted * 100))%")
                        fflush(stdout)
                    }
                    install.install { outcome in
                        do {
                            try outcome.get()
                            try Data("1\n".utf8).write(to: self.file("Installed"), options: .withoutOverwriting)
                            print("Guest installed. Boot offline and complete Setup Assistant inside the VM.")
                            exit(0)
                        } catch { stopWithError("Installation failed. \(error.localizedDescription)") }
                    }
                } catch { stopWithError("Cannot prepare VM. \(error.localizedDescription)") }
            }
        }
    }

    // A private datagram pair connects the NIC to a user-mode endpoint. No
    // host interface, NAT or bridged adapter is available to the guest.
    func makeLink(_ program: String, _ socket: String) throws -> FileHandle {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair) == 0 else { stopWithError("No private network link.") }
        for fd in pair {
            var size: Int32 = 65536
            guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
                  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, 4) == 0 else { stopWithError("Cannot configure link.") }
            size *= 4
            guard setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, 4) == 0 else { stopWithError("Cannot configure link.") }
        }
        let helper = Process()
        helper.executableURL = URL(fileURLWithPath: program)
        helper.arguments = [socket]
        helper.standardInput = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
        helper.terminationHandler = { _ in
            FileHandle.standardError.write(Data("Guest proxy stopped. Network disconnected.\n".utf8))
        }
        try helper.run()
        network = helper
        return FileHandle(fileDescriptor: pair[0], closeOnDealloc: true)
    }

    func boot(_ media: URL, link: FileHandle?, session: URL?) throws {
        exclusive()
        if let session {
            try cloneSession(from: directory, to: session)
            directory = session
        }
        let platform = VZMacPlatformConfiguration()
        let resources = try JSONDecoder().decode([UInt64].self, from: Data(contentsOf: file("Resources")))
        guard resources.count == 2, resources[0] <= 8, resources[1] <= 10 << 30,
              let model = VZMacHardwareModel(dataRepresentation: try Data(contentsOf: file("Hardware"))),
              model.isSupported,
              let id = VZMacMachineIdentifier(dataRepresentation: try Data(contentsOf: file("Machine"))) else {
            stopWithError("Invalid or incompatible VM.")
        }
        platform.hardwareModel = model
        platform.machineIdentifier = id
        platform.auxiliaryStorage = VZMacAuxiliaryStorage(contentsOf: file("Auxiliary"))
        let config = try configuration(platform: platform, cpu: Int(resources[0]), memory: resources[1], media: media, link: link)
        vm = VZVirtualMachine(configuration: config)
        vm.delegate = self
        let view = VZVirtualMachineView()
        view.virtualMachine = vm
        view.capturesSystemKeys = true
        let frame = NSRect(x: 0, y: 0, width: 1152, height: 720)
        window = NSWindow(contentRect: frame, styleMask: [.titled, .closable, .resizable, .miniaturizable],
                          backing: .buffered, defer: false)
        window.delegate = self
        window.title = "Secvelope • Claude Desktop • " + (link == nil ? "Offline" : "Filtered HTTPS")
        window.contentView = view
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        vm.start { result in
            if case .failure(let error) = result { stopWithError(error.localizedDescription) }
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        do { try vm.requestStop() }
        catch { print("Shut down macOS from the guest Apple menu.") }
        return false
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        _ = windowShouldClose(window)
        return .terminateCancel
    }
    func guestDidStop(_ virtualMachine: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        stopWithError(error.localizedDescription)
    }
}

let args = CommandLine.arguments
guard VZVirtualMachine.isSupported else { stopWithError("Apple virtualization is unavailable.") }
if args.count == 2 && args[1] == "check" {
    let checker = Desktop(URL(fileURLWithPath: args[0]).deletingLastPathComponent().path)
    do { try checker.checkDevices() }
    catch { stopWithError(error.localizedDescription) }
    print("Apple virtualization and offline device checks passed. No guest booted.")
    exit(0)
}
if args.count == 2 && args[1] == "restore-url" {
    VZMacOSRestoreImage.fetchLatestSupported { result in
        do { print(try result.get().url.absoluteString); exit(0) }
        catch { stopWithError(error.localizedDescription) }
    }
    dispatchMain()
}
if args.count == 3 && ["pick-offline", "pick-online", "sample"].contains(args[1]) {
    let workspace = URL(fileURLWithPath: args[0]).deletingLastPathComponent()
    let selected = workspace.appendingPathComponent("Approved")
    do {
        let policy = try ReadPolicy.load(URL(fileURLWithPath: args[2]))
        if args[1] == "sample" { try policy.sample(in: workspace, destination: selected) }
        else { try policy.pick(online: args[1] == "pick-online", destination: selected) }
        exit(0)
    } catch { stopWithError("File approval failed. Check types, paths, duplicates and size in Claude privacy policy v1. No guest started.") }
}
guard [4, 5, 6, 7].contains(args.count) else { stopWithError("Invalid VM invocation.") }
let desktop = Desktop(args[2])
let image = URL(fileURLWithPath: args[3])
if args[1] == "install" {
    desktop.install(image)
    CFRunLoopRun()
    stopWithError("Installation ended without a completion result.")
}
guard args[1] == "boot" else { stopWithError("Unknown operation.") }
let app = NSApplication.shared
app.setActivationPolicy(.regular)
app.delegate = desktop
do {
    let link = args.count >= 6 ? try desktop.makeLink(args[4], args[5]) : nil
    let session = args.count % 2 == 1 ? URL(fileURLWithPath: args.last!, isDirectory: true) : nil
    try desktop.boot(image, link: link, session: session)
    app.run()
} catch { stopWithError(error.localizedDescription) }

import Foundation
import AppKit
import Security

public enum ZpxPrivilegeLevel: String, Codable, Sendable {
    case user = "user"
    case rootElevated = "root_elevated"
}

public enum ZpxTCCRequirement: String, Codable, Sendable, CaseIterable {
    case none = "none"
    case fullDiskAccess = "full_disk_access"
    case localNetwork = "local_network"
    case bluetooth = "bluetooth"
    case automation = "automation"
    case developerTools = "developer_tools"
    case accessibility = "accessibility"

    public var displayName: String {
        switch self {
        case .none: return "None"
        case .fullDiskAccess: return "Full Disk Access"
        case .localNetwork: return "Local Network"
        case .bluetooth: return "Bluetooth"
        case .automation: return "Automation"
        case .developerTools: return "Developer Tools"
        case .accessibility: return "Accessibility"
        }
    }

    public var systemSettingsURL: URL? {
        switch self {
        case .none:
            return nil
        case .fullDiskAccess:
            return URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
        case .localNetwork:
            return URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork")
        case .bluetooth:
            return URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Bluetooth")
        case .automation:
            return URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Automation")
        case .developerTools:
            return URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_DevTools")
        case .accessibility:
            return URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
        }
    }
}

public struct ZpxPermissionAudit: Sendable {
    public let hasFullDiskAccess: Bool
    public let signingIdentitySummary: String
    public let isDeveloperIDSigned: Bool
    public let isAdHocSigned: Bool
}

@MainActor
public final class ZpxPrivilegeController: ObservableObject {
    @Published public var lastAudit: ZpxPermissionAudit?
    @Published public var isCheckingPermissions: Bool = false

    public init() {}

    public static func shellSingleQuote(_ value: String) -> String {
        let escaped = value.replacingOccurrences(of: "'", with: "'\\''")
        return "'\(escaped)'"
    }

    public static func appleScriptEscape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }

    public func runElevatedCommand(
        _ command: String,
        prompt: String = "ZeroPhoenix requires administrator privileges to run this system action."
    ) async -> (exitCode: Int32, stdout: String, stderr: String) {
        let wrapped = "/bin/bash -lc \(Self.shellSingleQuote(command))"
        let script = "do shell script \"\(Self.appleScriptEscape(wrapped))\" with prompt \"\(Self.appleScriptEscape(prompt))\" with administrator privileges"

        return await Task.detached(priority: .userInitiated) {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", script]

            let outPipe = Pipe()
            let errPipe = Pipe()
            proc.standardOutput = outPipe
            proc.standardError = errPipe

            do {
                try proc.run()
                proc.waitUntilExit()
                let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                return (
                    proc.terminationStatus,
                    String(data: outData, encoding: .utf8) ?? "",
                    String(data: errData, encoding: .utf8) ?? ""
                )
            } catch {
                return (-1, "", error.localizedDescription)
            }
        }.value
    }

    public func refreshAudit() {
        isCheckingPermissions = true
        let bundlePath = Bundle.main.bundlePath
        Task.detached(priority: .utility) {
            let fda = Self.probeFullDiskAccess()
            let sig = Self.inspectCodeSignature(bundlePath: bundlePath)
            let audit = ZpxPermissionAudit(
                hasFullDiskAccess: fda,
                signingIdentitySummary: sig.summary,
                isDeveloperIDSigned: sig.isDeveloperID,
                isAdHocSigned: sig.isAdHoc
            )
            await MainActor.run {
                self.lastAudit = audit
                self.isCheckingPermissions = false
            }
        }
    }

    public func openSystemSettings(for requirement: ZpxTCCRequirement) {
        guard let url = requirement.systemSettingsURL else { return }
        NSWorkspace.shared.open(url)
    }

    private nonisolated static func probeFullDiskAccess() -> Bool {
        let probes = [
            NSHomeDirectory() + "/Library/Safari/CloudTabs.db",
            NSHomeDirectory() + "/Library/Mail",
            "/Library/Application Support/com.apple.TCC/TCC.db"
        ]
        for path in probes {
            if FileManager.default.isReadableFile(atPath: path) {
                return true
            }
        }
        return false
    }

    private nonisolated static func inspectCodeSignature(bundlePath: String) -> (summary: String, isDeveloperID: Bool, isAdHoc: Bool) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        proc.arguments = ["-dv", "--verbose=2", bundlePath]
        let pipe = Pipe()
        proc.standardError = pipe
        proc.standardOutput = pipe
        do {
            try proc.run()
            proc.waitUntilExit()
            let text = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            let lines = text.components(separatedBy: .newlines)
            let authorities = lines.filter { $0.hasPrefix("Authority=") }
            if let first = authorities.first {
                let name = first.replacingOccurrences(of: "Authority=", with: "")
                return (name, name.contains("Developer ID Application"), false)
            }
            if text.contains("Signature=adhoc") {
                return ("Ad-hoc (sign with Developer ID in Terminal so TCC persists)", false, true)
            }
            return ("Unsigned / Unknown", false, true)
        } catch {
            return ("Check failed: \(error.localizedDescription)", false, true)
        }
    }
}

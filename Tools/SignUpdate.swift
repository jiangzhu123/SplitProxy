// Publisher only. Never ship this executable or a private key with SplitProxy.
import Foundation
import CryptoKit
import Security

typealias ReleaseKey = Curve25519.Signing.PrivateKey

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

func releaseKey(create: Bool) throws -> ReleaseKey {
    let item: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "com.splitproxy.macos.release-signing",
        kSecAttrAccount as String: "ed25519-v1",
    ]
    var query = item
    query[kSecReturnData as String] = true
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecSuccess, let data = result as? Data {
        return try ReleaseKey(rawRepresentation: data)
    }
    guard create, status == errSecItemNotFound else {
        fail("无法访问本机的 SplitProxy 发布密钥（\(status)）。请使用原发布 Mac 和钥匙串。")
    }
    let generated = ReleaseKey()
    var entry = item
    entry[kSecAttrLabel as String] = "SplitProxy · 私有更新签名"
    entry[kSecValueData as String] = generated.rawRepresentation
    let added = SecItemAdd(entry as CFDictionary, nil)
    guard added == errSecSuccess else { fail("无法保存发布密钥（\(added)）") }
    return generated
}

let args = CommandLine.arguments
guard args.count == 3 else { fail("Usage: sign-update PUBLIC_KEY --initialize|ARCHIVE") }
let publicFile = URL(fileURLWithPath: args[1])
let initialize = args[2] == "--initialize"
do {
    let key = try releaseKey(create: initialize && !FileManager.default.fileExists(atPath: publicFile.path))
    let publicData = Data((key.publicKey.rawRepresentation.base64EncodedString() + "\n").utf8)
    if initialize && !FileManager.default.fileExists(atPath: publicFile.path) {
        try publicData.write(to: publicFile, options: .withoutOverwriting)
    }
    guard try Data(contentsOf: publicFile) == publicData else { fail("密钥与应用内置公钥不匹配，拒绝签名。") }
    if initialize {
        print("发布密钥已存入本机钥匙串，公钥已核对。")
    } else {
        let file = URL(fileURLWithPath: args[2])
        let data = try Data(contentsOf: file, options: .mappedIfSafe)
        let signature = try key.signature(for: data)
        guard key.publicKey.isValidSignature(signature, for: data) else { fail("更新签名验证失败。") }
        try signature.write(to: file.appendingPathExtension("sig"), options: .atomic)
        print("已签名并验证 \(file.lastPathComponent)")
    }
} catch {
    fail("发布签名失败 · \(error.localizedDescription)")
}

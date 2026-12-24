import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// ML-DSA-65 and ML-DSA-87 keys inside the Secure Enclave (iOS 26). The private key never leaves that chip; `blob` is
/// the key encrypted by it and is of no use on any other device.
@objc(PqEnclave) public final class PqEnclave: NSObject {
    @objc public static func supports(_ type: String) -> Bool {
        guard #available(iOS 26.0, *) else { return false }
        return SecureEnclave.isAvailable && (type == "MLDSA65" || type == "MLDSA87")
    }

    /// [public key, blob]
    @objc public static func create(_ type: String, access: SecAccessControl) throws -> [Data] {
        guard #available(iOS 26.0, *) else { throw CocoaError(.featureUnsupported) }
        switch type {
        case "MLDSA65":
            let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: access)
            return [key.publicKey.rawRepresentation, key.dataRepresentation]
        case "MLDSA87":
            let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: access)
            return [key.publicKey.rawRepresentation, key.dataRepresentation]
        default: throw CocoaError(.featureUnsupported)
        }
    }

    /// Pure ML-DSA with an empty context over the digest, as the node checks it.
    @objc public static func sign(_ type: String, blob: Data, digest: Data, context: LAContext) throws -> Data {
        guard #available(iOS 26.0, *) else { throw CocoaError(.featureUnsupported) }
        switch type {
        case "MLDSA65": return try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blob, authenticationContext: context).signature(for: digest)
        case "MLDSA87": return try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: blob, authenticationContext: context).signature(for: digest)
        default: throw CocoaError(.featureUnsupported)
        }
    }
}

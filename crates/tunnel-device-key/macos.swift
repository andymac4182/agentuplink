import CryptoKit
import Foundation
import Security

// These values are part of the private Rust/Swift ABI. The Rust side maps
// every non-success value to one of its three public error categories.
private let statusOK: Int32 = 0
private let statusUnavailable: Int32 = 1
private let statusInvalidReference: Int32 = 2
private let statusOutputTooSmall: Int32 = 3
private let statusInvalidArgument: Int32 = 4
private let statusOperationFailed: Int32 = 5

private let maxReferenceLength: UInt64 = 8 * 1024

private func inputData(_ pointer: UnsafePointer<UInt8>?, length: UInt64) -> Data? {
    guard length <= UInt64(Int.max) else {
        return nil
    }
    if length == 0 {
        return Data()
    }
    guard let pointer else {
        return nil
    }
    return Data(bytes: pointer, count: Int(length))
}

private func referenceData(_ pointer: UnsafePointer<UInt8>?, length: UInt64) -> Data? {
    guard length > 0, length <= maxReferenceLength else {
        return nil
    }
    return inputData(pointer, length: length)
}

private func copyData(
    _ data: Data,
    to output: UnsafeMutablePointer<UInt8>?,
    capacity: UInt64,
    lengthOut: UnsafeMutablePointer<UInt64>?
) -> Int32 {
    guard let lengthOut else {
        return statusInvalidArgument
    }

    let length = UInt64(data.count)
    lengthOut.pointee = length
    guard length <= capacity else {
        return statusOutputTooSmall
    }
    if data.isEmpty {
        return statusOK
    }
    guard let output else {
        return statusInvalidArgument
    }

    var copied = false
    data.withUnsafeBytes { bytes in
        guard let source = bytes.bindMemory(to: UInt8.self).baseAddress else {
            return
        }
        output.update(from: source, count: data.count)
        copied = true
    }
    return copied ? statusOK : statusInvalidArgument
}

private func secureEnclaveAccessControl() -> SecAccessControl? {
    // After-first-unlock is required for an unattended device client. The
    // privateKeyUsage flag permits signing only; no biometric or passcode UI
    // policy is requested. The protection constant is this-device-only.
    SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        [.privateKeyUsage],
        nil
    )
}

private func loadPrivateKey(_ reference: Data) throws -> SecureEnclave.P256.Signing.PrivateKey {
    try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: reference)
}

/// Generates a non-exportable P-256 Secure Enclave key. The returned reference
/// is CryptoKit's opaque hardware-wrapped representation, not a keychain item.
@_cdecl("tunnel_device_key_swift_create")
public func tunnelDeviceKeySwiftCreate(
    _ referenceOut: UnsafeMutablePointer<UInt8>?,
    _ referenceCapacity: UInt64,
    _ referenceLengthOut: UnsafeMutablePointer<UInt64>?,
    _ publicKeyOut: UnsafeMutablePointer<UInt8>?,
    _ publicKeyCapacity: UInt64,
    _ publicKeyLengthOut: UnsafeMutablePointer<UInt64>?
) -> Int32 {
    guard SecureEnclave.isAvailable else {
        return statusUnavailable
    }
    guard let accessControl = secureEnclaveAccessControl() else {
        return statusInvalidArgument
    }

    do {
        let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
            compactRepresentable: true,
            accessControl: accessControl,
            authenticationContext: nil
        )
        let referenceStatus = copyData(
            privateKey.dataRepresentation,
            to: referenceOut,
            capacity: referenceCapacity,
            lengthOut: referenceLengthOut
        )
        guard referenceStatus == statusOK else {
            return referenceStatus
        }
        return copyData(
            privateKey.publicKey.x963Representation,
            to: publicKeyOut,
            capacity: publicKeyCapacity,
            lengthOut: publicKeyLengthOut
        )
    } catch {
        return statusOperationFailed
    }
}

/// Rehydrates a key only from its opaque CryptoKit representation and returns
/// the uncompressed SEC1/X9.63 public key for certificate and pinning checks.
@_cdecl("tunnel_device_key_swift_public_key")
public func tunnelDeviceKeySwiftPublicKey(
    _ reference: UnsafePointer<UInt8>?,
    _ referenceLength: UInt64,
    _ publicKeyOut: UnsafeMutablePointer<UInt8>?,
    _ publicKeyCapacity: UInt64,
    _ publicKeyLengthOut: UnsafeMutablePointer<UInt64>?
) -> Int32 {
    guard SecureEnclave.isAvailable else {
        return statusUnavailable
    }
    guard let reference = referenceData(reference, length: referenceLength) else {
        return statusInvalidArgument
    }

    do {
        let privateKey = try loadPrivateKey(reference)
        return copyData(
            privateKey.publicKey.x963Representation,
            to: publicKeyOut,
            capacity: publicKeyCapacity,
            lengthOut: publicKeyLengthOut
        )
    } catch {
        return statusInvalidReference
    }
}

/// Signs a message with the rehydrated Secure Enclave key and returns strict
/// DER ECDSA output. Inputs are copied into Swift-owned Data before use.
@_cdecl("tunnel_device_key_swift_sign")
public func tunnelDeviceKeySwiftSign(
    _ reference: UnsafePointer<UInt8>?,
    _ referenceLength: UInt64,
    _ message: UnsafePointer<UInt8>?,
    _ messageLength: UInt64,
    _ signatureOut: UnsafeMutablePointer<UInt8>?,
    _ signatureCapacity: UInt64,
    _ signatureLengthOut: UnsafeMutablePointer<UInt64>?
) -> Int32 {
    guard SecureEnclave.isAvailable else {
        return statusUnavailable
    }
    guard let reference = referenceData(reference, length: referenceLength),
          let message = inputData(message, length: messageLength)
    else {
        return statusInvalidArgument
    }

    do {
        let privateKey: SecureEnclave.P256.Signing.PrivateKey
        do {
            privateKey = try loadPrivateKey(reference)
        } catch {
            return statusInvalidReference
        }
        let signature = try privateKey.signature(for: message).derRepresentation
        return copyData(
            signature,
            to: signatureOut,
            capacity: signatureCapacity,
            lengthOut: signatureLengthOut
        )
    } catch {
        return statusOperationFailed
    }
}

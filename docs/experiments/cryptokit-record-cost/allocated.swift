import CryptoKit
import Foundation

enum ProbeError: Error {
    case arguments
    case command
    case payload
}

func report(_ message: String) {
    FileHandle.standardOutput.write(Data((message + "\n").utf8))
}

func verify(_ counter: UInt64, keys: [SymmetricKey], plaintext: Data, aad: Data) throws {
    var encodedNonce = [UInt8](repeating: 0, count: 12)
    for offset in 0..<8 {
        encodedNonce[11 - offset] = UInt8(truncatingIfNeeded: counter >> (offset * 8))
    }
    let nonce = try AES.GCM.Nonce(data: encodedNonce)
    for key in keys {
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        let opened = try AES.GCM.open(sealed, using: key, authenticating: aad)
        let matches = opened.withUnsafeBytes { (actual: UnsafeRawBufferPointer) in
            plaintext.withUnsafeBytes { (expected: UnsafeRawBufferPointer) in
                guard actual.count == expected.count && actual.count > 0 else { return false }
                return memcmp(actual.baseAddress!, expected.baseAddress!, actual.count) == 0
            }
        }
        guard matches else { throw ProbeError.payload }
    }
}

func run() throws {
    let arguments = CommandLine.arguments
    guard arguments.count == 3, let size = Int(arguments[1]), [1024, 16384].contains(size),
          let rounds = UInt64(arguments[2]), (1...65536).contains(rounds) else {
        throw ProbeError.arguments
    }
    let keys = (0..<3).map { _ in SymmetricKey(size: .bits256) }
    let plaintext = Data((0..<size).map { UInt8(truncatingIfNeeded: $0 * 31) })
    let aad = Data([0x17, 0x03, 0x03, UInt8(size >> 8), UInt8(truncatingIfNeeded: size)])
    let warmup: UInt64 = 128
    for counter in 0..<warmup {
        try verify(counter, keys: keys, plaintext: plaintext, aad: aad)
    }
    report("ready AES_256_GCM")
    guard readLine() == "start" else { throw ProbeError.command }
    for counter in warmup..<(warmup + rounds) {
        try verify(counter, keys: keys, plaintext: plaintext, aad: aad)
    }
    report("verified \(rounds)")
    guard readLine() == "stop" else { throw ProbeError.command }
}

try run()

/**
 * crypto.js - SafeX Web Cryptography Module
 * Implements PBKDF2-HMAC-SHA256, AES-GCM, and the EFBT1 binary package format.
 */

const MAGIC = new TextEncoder().encode("EFBT1");
const SALT_SIZE_BYTES = 16;
const GCM_IV_SIZE_BYTES = 12;
const CHUNK_SIZE_BYTES = 1024 * 1024; // 1 MiB per encrypted chunk (chunked AES-GCM)
const ALLOWED_ITERATIONS = new Set([100000, 390000, 600000]);
const ALLOWED_KEY_LENGTHS = new Set([128, 256]);

function validateCryptoParams(iterations, keyLength) {
    if (!Number.isInteger(iterations) || !ALLOWED_ITERATIONS.has(iterations)) {
        throw new Error(`Unsupported PBKDF2 iterations value: ${iterations}. Allowed: 100000, 390000, 600000.`);
    }
    if (!Number.isInteger(keyLength) || !ALLOWED_KEY_LENGTHS.has(keyLength)) {
        throw new Error(`Unsupported AES key length: ${keyLength}. Allowed: 128, 256.`);
    }
}

// Utility: Convert bytes to Base64
function toB64(buffer) {
    let binary = '';
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary);
}

// Utility: Convert Base64 to Uint8Array
function fromB64(b64) {
    const binary = window.atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

/**
 * Derives an AES key using PBKDF2-HMAC-SHA256.
 */
async function deriveKey(passphrase, salt, iterations, lengthBits) {
    const passBytes = new TextEncoder().encode(passphrase);
    const baseKey = await crypto.subtle.importKey(
        "raw",
        passBytes,
        "PBKDF2",
        false,
        ["deriveKey"]
    );
    return await crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: iterations,
            hash: "SHA-256"
        },
        baseKey,
        { name: "AES-GCM", length: lengthBits },
        false,
        ["encrypt", "decrypt"]
    );
}

/**
 * Builds per-chunk AAD binding the full header, chunk index, and final-chunk flag.
 */
function buildChunkAad(headerBytes, chunkIndex, isFinal) {
    const aad = new Uint8Array(headerBytes.byteLength + 5);
    aad.set(headerBytes, 0);
    const view = new DataView(aad.buffer, headerBytes.byteLength, 5);
    view.setUint32(0, chunkIndex, false);
    view.setUint8(4, isFinal ? 1 : 0);
    return aad;
}

/**
 * Yields fixed-size Uint8Array chunks from a File/Blob via file.stream().
 */
async function* streamFixedChunks(file, chunkSize) {
    if (file.size === 0) {
        yield { data: new Uint8Array(0), isFinal: true };
        return;
    }

    const reader = file.stream().getReader();
    let pending = new Uint8Array(0);
    let bytesYielded = 0;

    try {
        while (true) {
            while (pending.byteLength < chunkSize) {
                const { done, value } = await reader.read();
                if (done) {
                    if (pending.byteLength > 0) {
                        yield { data: pending, isFinal: true };
                        pending = new Uint8Array(0);
                    }
                    return;
                }
                if (value && value.byteLength > 0) {
                    const combined = new Uint8Array(pending.byteLength + value.byteLength);
                    combined.set(pending, 0);
                    combined.set(value, pending.byteLength);
                    pending = combined;
                }
            }

            const chunk = pending.slice(0, chunkSize);
            pending = pending.slice(chunkSize);
            bytesYielded += chunk.byteLength;
            const isFinal = bytesYielded >= file.size && pending.byteLength === 0;
            yield { data: chunk, isFinal };
            if (isFinal) return;
        }
    } finally {
        reader.releaseLock();
    }
}

/**
 * Encrypts a File in chunks and packages it into the EFBT1 v2 format.
 */
async function encryptFile(file, passphrase, config, progressCb) {
    validateCryptoParams(config.iterations, config.keyLength);
    progressCb(5, "Generating crypto primitives...");

    const salt = crypto.getRandomValues(new Uint8Array(SALT_SIZE_BYTES));

    progressCb(15, `Deriving key (${config.iterations} iterations)...`);
    const key = await deriveKey(passphrase, salt, config.iterations, config.keyLength);

    progressCb(25, "Preparing EFBT1 header...");
    let expIso = null;
    if (config.expirationHours && config.expirationHours > 0) {
        const d = new Date();
        d.setHours(d.getHours() + config.expirationHours);
        expIso = d.toISOString();
    }

    const headerObj = {
        version: 2,
        filename: file.name,
        file_size: file.size,
        salt: toB64(salt),
        iterations: config.iterations,
        key_length: config.keyLength,
        chunk_size: CHUNK_SIZE_BYTES,
        created_utc: new Date().toISOString(),
        expiration_utc: expIso
    };

    const headerBytes = new TextEncoder().encode(JSON.stringify(headerObj));
    const headerLenBuffer = new ArrayBuffer(4);
    new DataView(headerLenBuffer).setUint32(0, headerBytes.byteLength, false); // Big-endian

    const outputParts = [MAGIC, headerLenBuffer, headerBytes];

    progressCb(30, "Encrypting file in chunks (AES-GCM)...");
    let chunkIndex = 0;
    let bytesProcessed = 0;

    for await (const { data, isFinal } of streamFixedChunks(file, CHUNK_SIZE_BYTES)) {
        const iv = crypto.getRandomValues(new Uint8Array(GCM_IV_SIZE_BYTES));
        const aad = buildChunkAad(headerBytes, chunkIndex, isFinal);
        const encryptedChunk = await crypto.subtle.encrypt(
            {
                name: "AES-GCM",
                iv: iv,
                additionalData: aad
            },
            key,
            data
        );

        const chunkLenBuf = new ArrayBuffer(4);
        new DataView(chunkLenBuf).setUint32(0, encryptedChunk.byteLength, false);
        outputParts.push(iv, chunkLenBuf, encryptedChunk);

        bytesProcessed += data.byteLength;
        chunkIndex++;
        const pct = file.size > 0
            ? 30 + Math.floor((bytesProcessed / file.size) * 65)
            : 95;
        progressCb(Math.min(pct, 95), `Encrypting chunk ${chunkIndex}...`);
    }

    progressCb(98, "Assembling package...");
    const packageBlob = new Blob(outputParts, { type: "application/octet-stream" });

    progressCb(100, "Package assembled.");
    return { blob: packageBlob, filename: file.name + ".bin" };
}

/**
 * Parses only the metadata from an EFBT1 package.
 */
async function parsePackageMetadata(file) {
    // Read first 9 bytes for Magic and Header Length
    const prefixBlob = file.slice(0, 9);
    const prefixBuf = await prefixBlob.arrayBuffer();
    const prefixBytes = new Uint8Array(prefixBuf);
    
    // Verify Magic
    for (let i = 0; i < 5; i++) {
        if (prefixBytes[i] !== MAGIC[i]) throw new Error("Invalid package format (magic mismatch).");
    }
    
    // Read Header Length
    const headerLen = new DataView(prefixBuf).getUint32(5, false);
    if (headerLen <= 0 || headerLen > 64 * 1024) throw new Error("Invalid package header size.");
    
    // Read Header
    const headerBlob = file.slice(9, 9 + headerLen);
    const headerBuf = await headerBlob.arrayBuffer();
    const headerStr = new TextDecoder().decode(headerBuf);
    
    let header;
    try {
        header = JSON.parse(headerStr);
    } catch (e) {
        throw new Error("Failed to parse package header.");
    }
    
    return {
        header: header,
        headerBytes: new Uint8Array(headerBuf),
        headerLen: headerLen,
        dataOffset: 9 + headerLen
    };
}

/**
 * Decrypts an EFBT1 package (v1 single-blob or v2 chunked).
 */
async function decryptPackage(file, passphrase, config, progressCb) {
    progressCb(5, "Parsing package header...");
    const meta = await parsePackageMetadata(file);
    const { header, headerBytes, dataOffset } = meta;

    if (header.expiration_utc) {
        const expDate = new Date(header.expiration_utc);
        if (new Date() > expDate) {
            throw new Error("This package has passed its tamper-evident expiry time.");
        }
    }

    const salt = fromB64(header.salt);
    const iterations = header.iterations !== undefined ? header.iterations : config.iterations;
    const keyLength = header.key_length !== undefined ? header.key_length : config.keyLength;
    validateCryptoParams(iterations, keyLength);

    progressCb(15, `Deriving key (${iterations} iterations)...`);
    const key = await deriveKey(passphrase, salt, iterations, keyLength);

    if (!header.version || header.version === 1) {
        const iv = fromB64(header.iv);
        progressCb(50, "Reading encrypted payload...");
        const encryptedData = await file.slice(dataOffset).arrayBuffer();

        progressCb(70, "Decrypting (AES-GCM)...");
        try {
            const decryptedData = await crypto.subtle.decrypt(
                {
                    name: "AES-GCM",
                    iv: iv,
                    additionalData: headerBytes
                },
                key,
                encryptedData
            );
            progressCb(100, "Decryption successful.");
            return { blob: new Blob([decryptedData]), filename: header.filename };
        } catch (e) {
            throw new Error("Decryption failed. Incorrect passphrase or corrupted package.");
        }
    }

    if (header.version !== 2) {
        throw new Error(`Unsupported package version: ${header.version}`);
    }

    progressCb(25, "Decrypting chunks (AES-GCM)...");
    const decryptedParts = [];
    const totalPayloadBytes = file.size - dataOffset;
    let offset = dataOffset;
    let chunkIndex = 0;

    if (offset >= file.size) {
        throw new Error("Corrupted package: missing encrypted payload.");
    }

    while (offset < file.size) {
        if (offset + GCM_IV_SIZE_BYTES + 4 > file.size) {
            throw new Error("Corrupted package: truncated chunk header.");
        }

        const chunkHeaderBuf = await file.slice(offset, offset + GCM_IV_SIZE_BYTES + 4).arrayBuffer();
        const iv = new Uint8Array(chunkHeaderBuf, 0, GCM_IV_SIZE_BYTES);
        const cipherLen = new DataView(chunkHeaderBuf).getUint32(GCM_IV_SIZE_BYTES, false);
        offset += GCM_IV_SIZE_BYTES + 4;

        if (cipherLen < 16 || offset + cipherLen > file.size) {
            throw new Error("Corrupted package: invalid chunk length.");
        }

        const cipherBuf = await file.slice(offset, offset + cipherLen).arrayBuffer();
        offset += cipherLen;
        const isFinal = (offset === file.size);

        try {
            const aad = buildChunkAad(headerBytes, chunkIndex, isFinal);
            const decryptedChunk = await crypto.subtle.decrypt(
                {
                    name: "AES-GCM",
                    iv: iv,
                    additionalData: aad
                },
                key,
                cipherBuf
            );
            decryptedParts.push(decryptedChunk);
        } catch (e) {
            throw new Error("Decryption failed. Incorrect passphrase or corrupted package.");
        }

        chunkIndex++;
        const pct = totalPayloadBytes > 0
            ? 25 + Math.floor(((offset - dataOffset) / totalPayloadBytes) * 70)
            : 95;
        progressCb(Math.min(pct, 95), `Decrypting chunk ${chunkIndex}...`);
    }

    progressCb(100, "Decryption successful.");
    return { blob: new Blob(decryptedParts), filename: header.filename };
}

/**
 * Generates a strong random passphrase.
 */
function generateSecurePassphrase(length = 16) {
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+~`|}{[]:;?><,./-=";
    const array = new Uint32Array(length);
    crypto.getRandomValues(array);
    let pass = "";
    for (let i = 0; i < length; i++) {
        pass += charset[array[i] % charset.length];
    }
    return pass;
}

window.WarpCrypto = {
    encryptFile,
    decryptPackage,
    parsePackageMetadata,
    generateSecurePassphrase
};

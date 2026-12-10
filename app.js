/**
 * app.js - SafeX UI Coordinator
 */

document.addEventListener('DOMContentLoaded', () => {
    // === Theme Management ===
    const themeToggle = document.getElementById('theme-toggle');
    const htmlEl = document.documentElement;
    const iconSun = document.getElementById('theme-icon-sun');
    const iconMoon = document.getElementById('theme-icon-moon');

    function setTheme(theme) {
        htmlEl.setAttribute('data-theme', theme);
        localStorage.setItem('safex-theme', theme);
        if (theme === 'dark') {
            iconSun.style.display = 'block';
            iconMoon.style.display = 'none';
        } else {
            iconSun.style.display = 'none';
            iconMoon.style.display = 'block';
        }
    }

    const savedTheme = localStorage.getItem('safex-theme') || 
                       (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    setTheme(savedTheme);

    themeToggle.addEventListener('click', () => {
        const current = htmlEl.getAttribute('data-theme');
        setTheme(current === 'light' ? 'dark' : 'light');
    });

    // === Progress & Actions ===
    const progressBar = document.getElementById('progress-bar');
    const progressContainer = document.getElementById('progress-container');
    const successActions = document.getElementById('success-actions');
    const successText = document.getElementById('success-text');

    // Dummy log function to prevent errors from existing calls
    function log(message, type = 'system') {}

    function updateProgress(percent, message) {
        if (percent === 0) {
            progressContainer.classList.remove('hidden');
            successActions.classList.add('hidden'); // Hide previous success state
        }
        progressBar.style.width = `${percent}%`;
        if (percent === 100) {
            setTimeout(() => progressContainer.classList.add('hidden'), 2000);
        }
    }

    // === Info Modal / Tooltips ===
    const infoModal = document.getElementById('info-modal');
    const modalTitle = document.getElementById('modal-title');
    const modalBody = document.getElementById('modal-body');

    const infoData = {
        kdf: {
            title: "PBKDF2 Iterations",
            desc: "PBKDF2 (Password-Based Key Derivation Function 2) runs your password through a hash algorithm multiple times. This intentionally slows down the process of generating the encryption key, making it exponentially harder for attackers to brute-force your password."
        },
        aes: {
            title: "AES Key Length",
            desc: "AES-256-GCM with PBKDF2, 600k iterations (or 390k standard). AES-GCM provides authenticated encryption; both 256-bit and 128-bit key lengths are supported."
        }
    };

    document.querySelectorAll('.info-icon').forEach(icon => {
        icon.addEventListener('click', (e) => {
            const data = infoData[e.target.dataset.info];
            if (data) {
                modalTitle.textContent = data.title;
                modalBody.textContent = data.desc;
                infoModal.classList.add('active');
            }
        });
    });

    document.getElementById('modal-close').addEventListener('click', () => infoModal.classList.remove('active'));
    infoModal.addEventListener('click', (e) => {
        if (e.target === infoModal) infoModal.classList.remove('active');
    });

    // === Tabs Navigation ===
    const tabs = document.querySelectorAll('.tab-btn');
    const views = document.querySelectorAll('.view');
    tabs.forEach(tab => {
        tab.addEventListener('click', () => {
            tabs.forEach(t => t.classList.remove('active'));
            views.forEach(v => v.classList.remove('active'));
            tab.classList.add('active');
            document.getElementById(tab.dataset.target).classList.add('active');
        });
    });

    // === Advanced Settings Toggle ===
    const btnAdvanced = document.getElementById('toggle-advanced');
    const panelAdvanced = document.getElementById('advanced-settings');
    btnAdvanced.addEventListener('click', () => {
        const isHidden = panelAdvanced.classList.contains('hidden');
        if (isHidden) {
            panelAdvanced.classList.remove('hidden');
            btnAdvanced.parentElement.classList.add('open');
        } else {
            panelAdvanced.classList.add('hidden');
            btnAdvanced.parentElement.classList.remove('open');
        }
    });

    function getCryptoConfig() {
        const expirationHours = parseInt(document.getElementById('expiration-select')?.value || "0", 10);
        return {
            iterations: parseInt(document.getElementById('kdf-iterations').value, 10),
            keyLength: parseInt(document.getElementById('aes-key-length').value, 10),
            expirationHours: expirationHours
        };
    }

    // === Drag and Drop Utilities ===
    function setupDropZone(zoneId, inputId, onFileCallback, isMultiple = false) {
        const zone = document.getElementById(zoneId);
        const input = document.getElementById(inputId);

        zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('drag-active'); });
        zone.addEventListener('dragleave', () => zone.classList.remove('drag-active'));
        zone.addEventListener('drop', (e) => {
            e.preventDefault();
            zone.classList.remove('drag-active');
            if (e.dataTransfer.files.length) {
                input.files = e.dataTransfer.files;
                if (isMultiple) onFileCallback(Array.from(e.dataTransfer.files));
                else onFileCallback(e.dataTransfer.files[0]);
            }
        });
        input.addEventListener('change', (e) => {
            if (e.target.files.length) {
                if (isMultiple) onFileCallback(Array.from(e.target.files));
                else onFileCallback(e.target.files[0]);
            }
        });
    }

    // Utility: Format Bytes
    function formatBytes(bytes) {
        if (bytes === 0) return '0 B';
        const k = 1024, sizes = ['B', 'KB', 'MB', 'GB'], i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    }

    // === Encrypt Flow ===
    let currentEncryptFiles = [];
    const encryptInfo = document.getElementById('encrypt-file-info');
    const btnEncrypt = document.getElementById('btn-encrypt');
    const inputEncryptPass = document.getElementById('encrypt-passphrase');

    setupDropZone('encrypt-drop-zone', 'encrypt-file-input', (files) => {
        currentEncryptFiles = files;
        const totalSize = files.reduce((acc, f) => acc + f.size, 0);
        encryptInfo.querySelector('.file-name').textContent = files.length > 1 ? `${files.length} files selected` : files[0].name;
        encryptInfo.querySelector('.file-size').textContent = formatBytes(totalSize);
        encryptInfo.classList.remove('hidden');
        validateEncryptForm();
        log(`Selected ${files.length} file(s) for encryption`);
    }, true);

    document.getElementById('encrypt-clear-file').addEventListener('click', () => {
        currentEncryptFiles = [];
        document.getElementById('encrypt-file-input').value = '';
        encryptInfo.classList.add('hidden');
        validateEncryptForm();
    });

    inputEncryptPass.addEventListener('input', () => {
        validateEncryptForm();
        evaluateStrength(inputEncryptPass.value);
        if(typeof updateQRCode === 'function') updateQRCode(inputEncryptPass.value);
    });

    function validateEncryptForm() {
        btnEncrypt.disabled = !(currentEncryptFiles.length > 0 && inputEncryptPass.value.length >= 8);
    }

    // Password Visibility
    document.getElementById('toggle-encrypt-visibility').addEventListener('click', (e) => {
        inputEncryptPass.type = inputEncryptPass.type === 'password' ? 'text' : 'password';
    });
    document.getElementById('toggle-decrypt-visibility').addEventListener('click', (e) => {
        const inp = document.getElementById('decrypt-passphrase');
        inp.type = inp.type === 'password' ? 'text' : 'password';
    });

    // Password Generator
    document.getElementById('generate-passphrase').addEventListener('click', () => {
        const pass = window.WarpCrypto.generateSecurePassphrase(24);
        inputEncryptPass.value = pass;
        inputEncryptPass.type = 'text'; // Show generated pass
        validateEncryptForm();
        evaluateStrength(pass);
        if(typeof updateQRCode === 'function') updateQRCode(pass);
        log("Secure 24-character passphrase generated.");
    });

    // Strength Evaluator & QR Code
    const zxcvbnBar = document.getElementById('zxcvbn-bar');
    const zxcvbnText = document.getElementById('zxcvbn-text');
    const zxcvbnFeedback = document.getElementById('zxcvbn-feedback');
    const showQrBtn = document.getElementById('show-qr-btn');

    function evaluateStrength(pass) {
        if (!pass) {
            if (zxcvbnBar) zxcvbnBar.style.width = '0%';
            if (zxcvbnText) zxcvbnText.textContent = '';
            if (zxcvbnFeedback) zxcvbnFeedback.textContent = '';
            if (showQrBtn) showQrBtn.classList.add('hidden');
            return;
        }
        if (showQrBtn) showQrBtn.classList.remove('hidden');

        if (typeof zxcvbn !== 'undefined' && zxcvbnBar) {
            const result = zxcvbn(pass);
            const colors = ['var(--error)', 'var(--error)', 'var(--warning)', 'var(--primary)', 'var(--success)'];
            const labels = ['Very Weak', 'Weak', 'Medium', 'Strong', 'Excellent'];
            
            zxcvbnBar.style.width = `${(result.score === 0 ? 1 : result.score + 1) * 20}%`;
            zxcvbnBar.style.backgroundColor = colors[result.score];
            zxcvbnText.textContent = labels[result.score];
            zxcvbnFeedback.textContent = result.feedback.warning || (result.score < 3 ? `Cracked in ${result.crack_times_display.offline_fast_hashing_1e10_per_second}` : '');
        }
    }

    // QR Code Logic
    const qrSidePanel = document.getElementById('qr-side-panel');
    const sideQrContainer = document.getElementById('side-qrcode-container');
    let qrcodeObj = null;

    function updateQRCode(pass) {
        if (!qrSidePanel || !sideQrContainer) return;
        
        if (!pass || pass.length === 0) {
            qrSidePanel.classList.add('hidden');
            return;
        }
        
        qrSidePanel.classList.remove('hidden');
        sideQrContainer.innerHTML = '';
        qrcodeObj = new QRCode(sideQrContainer, {
            text: pass,
            width: 220,
            height: 220,
            colorDark : "#000000",
            colorLight : "#ffffff",
            correctLevel : QRCode.CorrectLevel.H
        });
    }

    btnEncrypt.addEventListener('click', async () => {
        try {
            btnEncrypt.disabled = true;
            updateProgress(0);
            const config = getCryptoConfig();
            
            let fileToEncrypt = currentEncryptFiles[0];
            
            // Handle multiple files by zipping
            if (currentEncryptFiles.length > 1) {
                updateProgress(5, "Zipping multiple files...");
                if (typeof JSZip === 'undefined') throw new Error("JSZip library not loaded.");
                const zip = new JSZip();
                for (const f of currentEncryptFiles) {
                    zip.file(f.name, f);
                }
                const zipBlob = await zip.generateAsync({type:"blob", compression: "STORE"});
                fileToEncrypt = new File([zipBlob], "SafeX_Archive.zip", { type: "application/zip" });
            }
            
            const result = await window.WarpCrypto.encryptFile(
                fileToEncrypt, 
                inputEncryptPass.value, 
                config, 
                updateProgress
            );
            
            showSuccessActions("Encryption complete!", result.blob, result.filename);
        } catch (e) {
            alert(`Encryption Error: ${e.message}`);
        } finally {
            validateEncryptForm();
        }
    });

    // === Decrypt Flow ===
    let currentDecryptFile = null;
    const decryptMeta = document.getElementById('decrypt-metadata');
    const btnDecrypt = document.getElementById('btn-decrypt');
    const inputDecryptPass = document.getElementById('decrypt-passphrase');

    setupDropZone('decrypt-drop-zone', 'decrypt-file-input', async (file) => {
        currentDecryptFile = file;
        try {
            const meta = await window.WarpCrypto.parsePackageMetadata(file);
            document.getElementById('meta-filename').textContent = meta.header.filename;
            document.getElementById('meta-size').textContent = formatBytes(meta.header.file_size);
            const d = new Date(meta.header.created_utc);
            document.getElementById('meta-date').textContent = isNaN(d) ? '-' : d.toLocaleString();
            
            if (meta.header.expiration_utc) {
                const expDate = new Date(meta.header.expiration_utc);
                if (new Date() > expDate) {
                    throw new Error("This package has passed its tamper-evident expiry time and will not be decrypted by this app.");
                } else {
                    document.getElementById('meta-date').textContent += ` (Expires: ${expDate.toLocaleString()})`;
                }
            }
            
            decryptMeta.classList.remove('hidden');
            validateDecryptForm();
            log(`Loaded encrypted package: ${file.name}`);
        } catch (e) {
            currentDecryptFile = null;
            decryptMeta.classList.add('hidden');
            log(`Failed to read package metadata: ${e.message}`, 'error');
            alert(`Error reading package: ${e.message}`);
        }
    });

    inputDecryptPass.addEventListener('input', validateDecryptForm);

    function validateDecryptForm() {
        btnDecrypt.disabled = !(currentDecryptFile && inputDecryptPass.value.length > 0);
    }

    btnDecrypt.addEventListener('click', async () => {
        try {
            btnDecrypt.disabled = true;
            updateProgress(0);
            const config = getCryptoConfig();
            
            const result = await window.WarpCrypto.decryptPackage(
                currentDecryptFile, 
                inputDecryptPass.value, 
                config, 
                updateProgress
            );
            
            showSuccessActions("Decryption complete!", result.blob, result.filename);
        } catch (e) {
            alert(e.message);
        } finally {
            validateDecryptForm();
        }
    });

    // === Success Actions & Sharing ===
    const btnDownload = document.getElementById('btn-download');
    const btnShare = document.getElementById('btn-share');
    let currentResultBlob = null;
    let currentResultFilename = '';

    function showSuccessActions(message, blob, filename) {
        successText.textContent = message;
        currentResultBlob = blob;
        currentResultFilename = filename;
        successActions.classList.remove('hidden');

        // Check if Web Share API with files is supported
        let file;
        try {
            file = new File([blob], filename, { type: blob.type || 'application/octet-stream' });
        } catch(e) { /* IE11 fallback, not relevant here but safe */ }
        
        if (navigator.canShare && file && navigator.canShare({ files: [file] })) {
            btnShare.style.display = 'inline-flex';
        } else {
            btnShare.style.display = 'none'; // Hide if not supported
        }
    }

    btnDownload.addEventListener('click', () => {
        if (currentResultBlob) triggerDownload(currentResultBlob, currentResultFilename);
    });

    btnShare.addEventListener('click', async () => {
        if (!currentResultBlob) return;
        const file = new File([currentResultBlob], currentResultFilename, { type: currentResultBlob.type || 'application/octet-stream' });
        try {
            await navigator.share({
                title: 'SafeX File',
                files: [file]
            });
        } catch (err) {
            if (err.name !== 'AbortError') {
                console.error("Share failed", err);
                triggerDownload(currentResultBlob, currentResultFilename); // Fallback
            }
        }
    });

    // Utility: Trigger Download
    function triggerDownload(blob, filename) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        setTimeout(() => {
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }, 100);
    }

    // === P2P Logic ===
    const p2pModeSend = document.getElementById('p2p-mode-send');
    const p2pModeRecv = document.getElementById('p2p-mode-recv');
    const p2pSenderUi = document.getElementById('p2p-sender-ui');
    const p2pReceiverUi = document.getElementById('p2p-receiver-ui');
    
    if (p2pModeSend) {
        p2pModeSend.addEventListener('click', () => {
            p2pModeSend.classList.replace('secondary', 'primary');
            p2pModeRecv.classList.replace('primary', 'secondary');
            p2pSenderUi.classList.remove('hidden');
            p2pReceiverUi.classList.add('hidden');
            initSenderMode();
        });

        p2pModeRecv.addEventListener('click', () => {
            p2pModeRecv.classList.replace('secondary', 'primary');
            p2pModeSend.classList.replace('primary', 'secondary');
            p2pReceiverUi.classList.remove('hidden');
            p2pSenderUi.classList.add('hidden');
        });

        function initSenderMode() {
            if (!window.Peer) {
                alert("PeerJS library not loaded");
                return;
            }
            document.getElementById('p2p-my-id').value = "Loading...";
            window.WarpP2P.initSender(
                (id) => { document.getElementById('p2p-my-id').value = id; },
                () => { 
                    document.getElementById('p2p-send-controls').classList.remove('hidden'); 
                    alert("Receiver connected! You can now send files.");
                },
                (data) => { console.log(data); },
                (err) => { alert("P2P Error: " + err); }
            );
        }

        // Sender setup
        let p2pSendFiles = [];
        setupDropZone('p2p-drop-zone', 'p2p-file-input', (files) => {
            p2pSendFiles = files;
            const totalSize = files.reduce((acc, f) => acc + f.size, 0);
            document.querySelector('#p2p-send-info .file-name').textContent = files.length > 1 ? `${files.length} files` : files[0].name;
            document.querySelector('#p2p-send-info .file-size').textContent = formatBytes(totalSize);
            document.getElementById('p2p-send-info').classList.remove('hidden');
            document.getElementById('p2p-send-btn').disabled = false;
        }, true);

        document.getElementById('p2p-send-btn').addEventListener('click', async () => {
            const pass = document.getElementById('p2p-passphrase').value;
            if (!pass || p2pSendFiles.length === 0) return alert("Enter passphrase and select files");
            
            try {
                updateProgress(0);
                document.getElementById('p2p-send-btn').disabled = true;
                let fileToEncrypt = p2pSendFiles[0];
                if (p2pSendFiles.length > 1) {
                    updateProgress(5, "Zipping files...");
                    const zip = new JSZip();
                    for (const f of p2pSendFiles) zip.file(f.name, f);
                    const zipBlob = await zip.generateAsync({type:"blob", compression: "STORE"});
                    fileToEncrypt = new File([zipBlob], "P2P_Archive.zip", { type: "application/zip" });
                }
                
                const result = await window.WarpCrypto.encryptFile(fileToEncrypt, pass, getCryptoConfig(), updateProgress);
                updateProgress(90, "Sending over P2P network...");
                const sent = window.WarpP2P.sendBlob(result.blob);
                if (sent) {
                    updateProgress(100, "");
                    alert("File sent successfully!");
                } else {
                    throw new Error("Connection lost");
                }
            } catch (e) {
                alert(e.message);
            } finally {
                document.getElementById('p2p-send-btn').disabled = false;
            }
        });

        // Receiver setup
        let p2pRecvBlob = null;
        document.getElementById('p2p-connect-btn').addEventListener('click', () => {
            const tid = document.getElementById('p2p-target-id').value;
            if (!tid) return;
            document.getElementById('p2p-connect-btn').disabled = true;
            document.getElementById('p2p-connect-btn').textContent = "Connecting...";
            
            window.WarpP2P.initReceiver(
                tid,
                () => {
                    document.getElementById('p2p-connect-btn').textContent = "Connected";
                    document.getElementById('p2p-recv-controls').classList.remove('hidden');
                },
                (data) => {
                    if (data instanceof ArrayBuffer || data instanceof Blob) {
                        p2pRecvBlob = new Blob([data]);
                        document.getElementById('p2p-recv-blob-ui').classList.remove('hidden');
                        document.getElementById('p2p-decrypt-btn').disabled = false;
                    }
                },
                (err) => { alert("P2P Error: " + err); document.getElementById('p2p-connect-btn').disabled = false; document.getElementById('p2p-connect-btn').textContent = "Connect"; }
            );
        });

        document.getElementById('p2p-decrypt-btn').addEventListener('click', async () => {
            const pass = document.getElementById('p2p-recv-passphrase').value;
            if (!pass || !p2pRecvBlob) return;
            
            try {
                updateProgress(0);
                const file = new File([p2pRecvBlob], "p2p_transfer.bin");
                const result = await window.WarpCrypto.decryptPackage(file, pass, getCryptoConfig(), updateProgress);
                showSuccessActions("Decryption complete!", result.blob, result.filename);
            } catch(e) {
                alert(e.message);
            }
        });
    }

});

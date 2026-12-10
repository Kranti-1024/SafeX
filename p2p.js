/**
 * p2p.js - WebRTC PeerJS wrapper
 */

window.WarpP2P = {
    peer: null,
    conn: null,

    initSender: function(onId, onConnect, onData, onError) {
        if (this.peer) this.peer.destroy();
        // Generate random 6-digit ID using CSPRNG
        const randBuf = new Uint32Array(1);
        crypto.getRandomValues(randBuf);
        const myId = (100000 + (randBuf[0] % 900000)).toString();
        this.peer = new Peer(myId);
        
        this.peer.on('open', (id) => onId(id));
        this.peer.on('connection', (c) => {
            this.conn = c;
            c.on('open', () => onConnect());
            c.on('data', (data) => onData(data));
            c.on('error', (err) => onError(err));
        });
        this.peer.on('error', (err) => onError(err));
    },

    initReceiver: function(targetId, onConnect, onData, onError) {
        if (this.peer) this.peer.destroy();
        this.peer = new Peer();
        this.peer.on('open', () => {
            this.conn = this.peer.connect(targetId, { reliable: true });
            this.conn.on('open', () => onConnect());
            this.conn.on('data', (data) => onData(data));
            this.conn.on('error', (err) => onError(err));
        });
        this.peer.on('error', (err) => onError(err));
    },

    sendBlob: function(blob) {
        if (this.conn && this.conn.open) {
            this.conn.send(blob);
            return true;
        }
        return false;
    }
};

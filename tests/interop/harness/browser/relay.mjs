import {createSocket} from 'node:dgram';

// Local-only test relay. DTLS/STUN/SRTP bytes remain opaque and unchanged;
// only clear RTP routing fields are inspected to choose one media datagram.
export class Relay {
  constructor(sentTimestamps, recovery) {
    this.sentTimestamps = sentTimestamps;
    this.recovery = recovery;
    this.timers = new Set(); this.suppressed = new Set();
    this.trace = [];
    this.timestamps = new Set();
    this.largeTimestamps = new Set();
    this.evidence = {forwarded: 0, mediaPackets: 0, rtxAfterDrop: 0, originalRepeated: false};
  }
  async rewrite(description, side) {
    const candidate = description.sdp.split('\r\n').map(line => line.match(/^a=candidate:\S+ 1 udp \d+ ([\d.]+) (\d+) typ host/i)).find(Boolean);
    if (!candidate) throw new Error('No IPv4 UDP host candidate for local relay');
    const endpoint = {address: candidate[1], port: Number(candidate[2])};
    if (side === 'left') {
      this.left = endpoint;
      this.mediaTypes = new Set(); this.rtxTypes = new Set();
      for (const match of description.sdp.matchAll(/^a=rtpmap:(\d+) (\w+)\/90000/gm)) {
        const types = match[2].toLowerCase() === 'rtx' ? this.rtxTypes : this.mediaTypes;
        if (match[2].toLowerCase() !== 'ulpfec') types.add(Number(match[1]));
      }
      this.socket = createSocket('udp4');
      this.socket.on('error', error => { this.evidence.error = error.stack; });
      this.socket.on('message', (packet, source) => this.forward(packet, source));
      await new Promise((resolve, reject) => {
        this.socket.once('error', reject); this.socket.bind(0, endpoint.address, resolve);
      });
    } else this.right = endpoint;
    const relay = this.socket.address();
    const lines = description.sdp.split('\r\n').filter(line => line && !line.startsWith('a=candidate:') && line !== 'a=end-of-candidates'
      && !(this.recovery === 'fec' && /^a=rtcp-fb:\d+ nack$/.test(line)));
    lines.push(`a=candidate:1 1 udp 2130706431 ${relay.address} ${relay.port} typ host`, 'a=end-of-candidates', '');
    this.evidence[side] = endpoint;
    this.evidence.relay = {address: relay.address, port: relay.port};
    return {type: description.type, sdp: lines.join('\r\n')};
  }
  forward(packet, source) {
    if (!this.left || !this.right) return;
    const fromLeft = source.port === this.left.port && source.address === this.left.address;
    const fromRight = source.port === this.right.port && source.address === this.right.address;
    if (!fromLeft && !fromRight) return;
    const rtp = packet.length >= 12 && packet[0] >> 6 === 2 && !(packet[1] >= 192 && packet[1] <= 223);
    if (fromLeft && rtp) {
      const type = packet[1] & 127;
      const sequence = packet.readUInt16BE(2), timestamp = packet.readUInt32BE(4), ssrc = packet.readUInt32BE(8);
      const event = {type, sequence, timestamp, ssrc, bytes: packet.length, action: 'forward'};
      this.trace.push(event);
      if (this.mediaTypes.has(type) && !(packet[0] & 32) && this.sentTimestamps.has(timestamp)) {
        const firstForTimestamp = !this.timestamps.has(timestamp);
        this.timestamps.add(timestamp);
        const firstLargeForTimestamp = packet.length >= 800 && !this.largeTimestamps.has(timestamp);
        if (packet.length >= 800) this.largeTimestamps.add(timestamp);
        this.evidence.mediaPackets++;
        this.firstMediaTime ??= Date.now();
        const warmups = this.evidence.warmupDrops ??= [];
        if (this.recovery === 'fec' && Date.now() - this.firstMediaTime < 2000 && this.evidence.mediaPackets % 8 === 0) {
          warmups.push({sequence, timestamp, ssrc});
          this.suppressed.add(`${ssrc}/${sequence}`); event.action = 'warmup-drop'; return;
        }
        const dropThreshold = this.recovery === 'fec' ? 30 : 10;
        const selectedPacket = this.recovery === 'fec' ? firstLargeForTimestamp : firstForTimestamp;
        if (!this.evidence.dropped && selectedPacket && this.evidence.mediaPackets >= dropThreshold
          && (this.recovery !== 'fec' || (this.sentTimestamps.get(timestamp) === 'key' && Date.now() - this.firstMediaTime >= 6000))) {
          this.evidence.dropped = {type, sequence, timestamp, ssrc, bytes: packet.length};
          event.action = 'drop'; this.droppedPacket = Buffer.from(packet);
          return;
        }
        if (this.recovery === 'fec' && (this.suppressed.has(`${ssrc}/${sequence}`)
          || (this.evidence.dropped?.sequence === sequence && this.evidence.dropped?.ssrc === ssrc))) {
          event.action = 'suppress-retransmission'; this.evidence.suppressedRetransmissions = (this.evidence.suppressedRetransmissions ?? 0) + 1; return;
        }
        if (this.evidence.dropped?.sequence === sequence && this.evidence.dropped?.ssrc === ssrc)
          this.evidence.originalRepeated = true;
      }
      if (this.evidence.dropped && this.rtxTypes.has(type)) this.evidence.rtxAfterDrop++;
    }
    const destination = fromLeft ? this.right : this.left;
    const send = () => this.socket.send(packet, destination.port, destination.address);
    if (this.recovery === 'fec') {
      this.evidence.oneWayDelayMs = 100;
      const timer = setTimeout(() => { this.timers.delete(timer); send(); }, 100);
      this.timers.add(timer);
    } else send();
    this.evidence.forwarded++;
  }
  async close() {
    for (const timer of this.timers) clearTimeout(timer);
    if (this.socket) await new Promise(resolve => this.socket.close(resolve));
  }
}

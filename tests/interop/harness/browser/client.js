window.run_rsdave_case = async ({codec, recovery, membership = false, fps = 6, width, height, minimumDurationMs = 0}) => {
  const canvas = document.querySelector('canvas');
  canvas.width = width ?? (recovery === 'fec' ? 320 : 128); canvas.height = height ?? (recovery === 'fec' ? 240 : 96);
  const context = canvas.getContext('2d');
  const background = context.createImageData(canvas.width, canvas.height);
  for (let i = 0; i < background.data.length; i += 4) {
    const value = Math.imul(i / 4 + 1, 2654435761) >>> 0;
    background.data[i] = value & 255; background.data[i + 1] = (value >>> 8) & 255;
    background.data[i + 2] = (value >>> 16) & 255; background.data[i + 3] = 255;
  }
  let tick = 0;
  const draw = () => {
    if (recovery === 'fec') context.putImageData(background, 0, 0);
    else { context.fillStyle = '#163a63'; context.fillRect(0, 0, canvas.width, canvas.height); }
    context.fillStyle = '#fca311'; context.fillRect((tick * 7) % (canvas.width - 32), 12, 32, 48);
    context.fillStyle = 'white'; context.font = '16px monospace'; context.fillText(String(tick++), 8, 86);
  };
  draw();
  const timer = setInterval(draw, 1000 / Math.max(10, fps));
  const stream = canvas.captureStream(fps);
  const left = new RTCPeerConnection({encodedInsertableStreams: true});
  const right = new RTCPeerConnection({encodedInsertableStreams: true});
  const video = document.querySelector('video');
  const errors = [];
  const pipes = [];
  let sent = 0, received = 0, displayed = 0;
  const receivedEpochs = {}, displayedEpochs = {}, timestampEpochs = new Map();
  const transformMs = {encrypt: [], decrypt: []};
  const encodedAt = new Map(), encodedToDisplayMs = [];
  window.reset_rsdave_measurements = () => {
    transformMs.encrypt.length = transformMs.decrypt.length = encodedToDisplayMs.length = 0;
  };
  const pixels = new Set();
  const decoded = document.createElement('canvas'); decoded.width = 128; decoded.height = 96;
  const decodedContext = decoded.getContext('2d', {willReadFrequently: true});
  const display = async (now, metadata) => {
    const submitted = encodedAt.get(metadata.rtpTimestamp);
    if (submitted !== undefined) encodedToDisplayMs.push(now - submitted);
    decodedContext.drawImage(video, 0, 0, 128, 96);
    const hash = await crypto.subtle.digest('SHA-256', decodedContext.getImageData(0, 0, 128, 96).data);
    pixels.add(Array.from(new Uint8Array(hash), x => x.toString(16).padStart(2, '0')).join(''));
    displayed++;
    const epoch = timestampEpochs.get(metadata.rtpTimestamp);
    if (epoch !== undefined) displayedEpochs[epoch] = (displayedEpochs[epoch] ?? 0) + 1;
    if (right.connectionState !== 'closed') video.requestVideoFrameCallback(display);
  };
  video.requestVideoFrameCallback(display);
  const transform = (endpoint, operation) => {
    const encoded = endpoint.createEncodedStreams();
    pipes.push(encoded.readable.pipeThrough(new TransformStream({async transform(frame, controller) {
      try {
        const started = performance.now();
        if (operation === 'encrypt') encodedAt.set(frame.timestamp, started);
        const response = await fetch('/crypt', {method: 'POST', headers: {'content-type': 'application/json'},
          body: JSON.stringify({op: operation, codec, timestamp: frame.timestamp, frameType: frame.type, bytes: Array.from(new Uint8Array(frame.data))})});
        const result = await response.json();
        transformMs[operation].push(performance.now() - started);
        if (!response.ok) throw new Error(result.error);
        if (result.drop) return;
        // WebRTC takes ownership on enqueue; each frame needs its own backing buffer.
        frame.data = Uint8Array.from(result.bytes).buffer;
        operation === 'encrypt' ? sent++ : received++;
        if (operation === 'decrypt' && result.epoch !== undefined) {
          timestampEpochs.set(frame.timestamp, result.epoch);
          receivedEpochs[result.epoch] = (receivedEpochs[result.epoch] ?? 0) + 1;
        }
        controller.enqueue(frame);
      } catch (error) { errors.push(`${operation}: ${error.message}`); }
    }})).pipeTo(encoded.writable).catch(error => errors.push(error.message)));
  };
  right.ontrack = event => {
    transform(event.receiver, 'decrypt');
    video.srcObject = new MediaStream([event.track]);
    video.play().catch(error => errors.push(error.message));
  };
  const sender = left.addTrack(stream.getVideoTracks()[0], stream);
  const capabilities = RTCRtpSender.getCapabilities('video').codecs;
  const primary = capabilities.find(item => item.mimeType.toLowerCase() === `video/${codec}`);
  if (!primary) throw new Error(`Browser cannot encode ${codec}`);
  const repairTypes = recovery === 'rtx' ? /\/rtx$/i : /\/(red|ulpfec)$/i;
  left.getTransceivers()[0].setCodecPreferences([primary, ...capabilities.filter(item => repairTypes.test(item.mimeType))]);
  transform(sender, 'encrypt');
  const gather = peer => new Promise((resolve, reject) => {
    if (peer.iceGatheringState === 'complete') return resolve();
    const timeout = setTimeout(() => reject(new Error('ICE gathering timeout')), 10000);
    peer.addEventListener('icegatheringstatechange', () => {
      if (peer.iceGatheringState === 'complete') { clearTimeout(timeout); resolve(); }
    });
  });
  let resize;
  let succeeded = false;
  window.stop_rsdave_case = () => {
    clearInterval(timer); clearTimeout(resize); stream.getTracks().forEach(track => track.stop());
    left.close(); right.close();
  };
  try {
    await left.setLocalDescription(await left.createOffer()); await gather(left);
    const relay = async (description, side) => {
      const response = await fetch('/relay', {method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({description, side})});
      const result = await response.json(); if (!response.ok) throw new Error(result.error);
      return result;
    };
    await right.setRemoteDescription(await relay(left.localDescription, 'left'));
    await right.setLocalDescription(await right.createAnswer()); await gather(right);
    await left.setRemoteDescription(await relay(right.localDescription, 'right'));
    if (width !== undefined) {
      const parameters = sender.getParameters();
      parameters.encodings[0].scaleResolutionDownBy = 1;
      parameters.encodings[0].maxFramerate = fps;
      parameters.encodings[0].maxBitrate = 3000000;
      parameters.degradationPreference = 'maintain-resolution';
      await sender.setParameters(parameters);
    }
    if (recovery === 'fec') resize = setTimeout(async () => {
      try {
        const parameters = sender.getParameters();
        parameters.encodings[0].scaleResolutionDownBy = 2;
        await sender.setParameters(parameters);
      } catch (error) { errors.push(error.message); }
    }, 7500);
    if (membership) {
      const wait = async predicate => {
        const deadline = performance.now() + 20000;
        while (!predicate() && !errors.length && performance.now() < deadline)
          await new Promise(resolve => setTimeout(resolve, 50));
        if (!predicate() || errors.length) throw new Error(`MLS playback checkpoint failed: ${JSON.stringify({receivedEpochs, displayedEpochs, errors})}`);
      };
      const control = async action => {
        const response = await fetch('/membership', {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({action})});
        const result = await response.json(); if (!response.ok) throw new Error(result.error);
      };
      await wait(() => displayedEpochs[1] >= 8);
      await control('add-prepare');
      let before = receivedEpochs[1];
      await wait(() => receivedEpochs[1] >= before + 3);
      await control('add-execute');
      await wait(() => displayedEpochs[2] >= 8);
      await control('remove-prepare');
      before = receivedEpochs[2];
      await wait(() => receivedEpochs[2] >= before + 3);
      await control('remove-execute');
      const postRemovalMinimum = receivedEpochs[2] + 8;
      await wait(() => displayedEpochs[3] >= postRemovalMinimum);
    }
    const stats = async peer => [...(await peer.getStats()).values()].filter(item =>
      ['inbound-rtp', 'outbound-rtp', 'codec', 'candidate-pair'].includes(item.type));
    window.snapshot_rsdave_case = async () => ({sent, received, displayed, transformMs, encodedToDisplayMs,
      senderStats: await stats(left), receiverStats: await stats(right)});
    const minimum = recovery === 'fec' ? 60 : 20;
    const started = performance.now();
    const deadline = started + Math.max(45000, minimumDurationMs + 10000);
    while ((displayed < minimum || received < minimum || performance.now() - started < minimumDurationMs) && performance.now() < deadline && !errors.length)
      await new Promise(resolve => setTimeout(resolve, 100));
    const result = {codec, sent, received, displayed, receivedEpochs, displayedEpochs, decodedPixelHashes: [...pixels], errors,
      connectionStates: [left.connectionState, right.connectionState],
      offer: left.localDescription.sdp, answer: right.localDescription.sdp,
      senderStats: await stats(left), receiverStats: await stats(right)};
    if (displayed < minimum || received < minimum || pixels.size < 2 || errors.length)
      throw new Error(`Browser playback failed: ${JSON.stringify(result)}`);
    succeeded = true;
    return result;
  } finally {
    if (!succeeded) window.stop_rsdave_case();
  }
};

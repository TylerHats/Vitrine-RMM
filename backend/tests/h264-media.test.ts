import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vitrine-test-h264-'));
const tmpDataDir = path.join(tmpRoot, 'data');
const tmpBrandingDir = path.join(tmpRoot, 'branding');
fs.mkdirSync(tmpDataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(tmpBrandingDir, { recursive: true, mode: 0o755 });
process.env.DATA_DIR = tmpDataDir;
process.env.BRANDING_DIR = tmpBrandingDir;
process.env.VITRINE_MASTER_KEY = 'vitrine-test-master-key-h264-32b!';

let dbMod: typeof import('../src/db/index.js');

function createMockViewerSocket() {
  const jsonMessages: any[] = [];
  const binaryPackets: Buffer[] = [];
  return {
    readyState: 1,
    bufferedAmount: 0,
    jsonMessages,
    binaryPackets,
    send(payload: any, opts?: { binary?: boolean }) {
      if (opts?.binary || Buffer.isBuffer(payload)) {
        binaryPackets.push(Buffer.from(payload));
      } else if (typeof payload === 'string') {
        try {
          jsonMessages.push(JSON.parse(payload));
        } catch {
          jsonMessages.push(payload);
        }
      }
    },
    close() {
      this.readyState = 3;
    }
  };
}

test.before(async () => {
  dbMod = await import('../src/db/index.js');
  const auditMod = await import('../src/services/audit/index.js');
  dbMod.registerAuditRowSealer(auditMod.sealAuditRowByRowId);
  dbMod.initDatabase();
  dbMod.runDatabaseMigrations();
});

test.after(() => {
  try {
    dbMod?.closeDatabase();
  } catch {
    // Ignore cleanup errors
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('mediaHub negotiates H.264 per viewer_capabilities, wraps VH26 frames, replays keyframes, and falls back to JPEG on mixed viewers', async () => {
  const { mediaHub } = await import('../src/services/media/mediaHub.js');
  const sentToAgent: Array<{ deviceId: string; payload: any }> = [];
  mediaHub.registerCommandSender((deviceId, payload) => {
    sentToAgent.push({ deviceId, payload });
    return true;
  });
  mediaHub.registerCapabilityChecker((_deviceId, cap) => cap === 'h264');
  dbMod.db.prepare('UPDATE settings SET h264_streaming_enabled = 1 WHERE id = 1').run();

  const sid = 'sess-h264-neg-1';
  const v1 = createMockViewerSocket();
  const v2 = createMockViewerSocket();
  const vGuest = createMockViewerSocket();

  mediaHub.createMediaSession({
    sessionId: sid,
    deviceId: 'dev-h264-1',
    mode: 'interactive',
    technician: 'tech_h264',
    ownerUserId: 'usr-tech-h264',
    recordingEnabled: false
  });
  sentToAgent.length = 0;

  try {
    // 1. Attach H.264-capable viewer & send viewer_capabilities even in viewOnly mode -> negotiates H.264
    assert.equal(mediaHub.attachViewer(sid, v1), true);
    assert.equal(
      mediaHub.forwardViewerMessage(
        sid,
        JSON.stringify({ type: 'viewer_capabilities', codecs: ['h264', 'jpeg'] }),
        { viewOnly: true, isGuest: false, isGhostPermitted: false, viewerSocket: v1 }
      ),
      true
    );
    assert.ok(sentToAgent.some((m) => m.payload?.type === 'set_codec' && m.payload?.codec === 'h264'));
    assert.ok(sentToAgent.some((m) => m.payload?.type === 'request_keyframe'));

    // Quality/control commands remain blocked for viewOnly viewers even after viewer_capabilities succeeded
    sentToAgent.length = 0;
    assert.equal(
      mediaHub.forwardViewerMessage(
        sid,
        JSON.stringify({ type: 'set_quality', fps: 24 }),
        { viewOnly: true, isGuest: false, isGhostPermitted: false, viewerSocket: v1 }
      ),
      false
    );
    assert.equal(sentToAgent.length, 0);

    // 2. Agent delivers H.264 keyframe AU -> mediaHub broadcasts exact 13-byte VH26 header + payload
    const fakeIdr = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1f, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84]);
    mediaHub.handleAgentH264Frame(sid, 1280, 720, true, 42150, fakeIdr);
    assert.equal(v1.binaryPackets.length, 1);
    const pkt1 = v1.binaryPackets[0];
    assert.equal(pkt1.subarray(0, 4).toString('ascii'), 'VH26');
    assert.equal(pkt1[4], 0x01); // keyframe flag
    assert.equal(pkt1.readUInt16BE(5), 1280);
    assert.equal(pkt1.readUInt16BE(7), 720);
    assert.equal(pkt1.readUInt32BE(9), 42150);
    assert.deepEqual(pkt1.subarray(13), fakeIdr);

    // 3. Newly attached viewer immediately receives cached lastH264Keyframe on attach
    assert.equal(mediaHub.attachViewer(sid, v2), true);
    assert.equal(v2.binaryPackets.length, 1);
    assert.equal(v2.binaryPackets[0].subarray(0, 4).toString('ascii'), 'VH26');
    assert.equal(v2.binaryPackets[0][4], 0x01);
    assert.deepEqual(v2.binaryPackets[0].subarray(13), fakeIdr);

    // 4. Guest viewer attaches advertising only JPEG -> mediaHub downgrades stream back to JPEG
    sentToAgent.length = 0;
    assert.equal(mediaHub.attachViewer(sid, vGuest), true);
    assert.equal(
      mediaHub.forwardViewerMessage(
        sid,
        JSON.stringify({ type: 'viewer_capabilities', codecs: ['jpeg'] }),
        { viewOnly: false, isGuest: true, isGhostPermitted: false, viewerSocket: vGuest }
      ),
      true
    );
    assert.ok(sentToAgent.some((m) => m.payload?.type === 'set_codec' && m.payload?.codec === 'jpeg'));

    // JPEG frame delivery works seamlessly after downgrade
    const fakeJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9]);
    const prevV1Count = v1.binaryPackets.length;
    mediaHub.handleAgentFrame(sid, 1280, 720, fakeJpeg);
    assert.equal(v1.binaryPackets.length, prevV1Count + 1);
    const jPkt = v1.binaryPackets[v1.binaryPackets.length - 1];
    assert.equal(jPkt.readUInt16BE(0), 1280);
    assert.equal(jPkt.readUInt16BE(2), 720);
    assert.deepEqual(jPkt.subarray(4), fakeJpeg);
  } finally {
    await mediaHub.closeMediaSession(sid, 'test cleanup');
  }
});

test('mediaHub H.264 recording waits for a keyframe before spawning FFmpeg', async () => {
  const { mediaHub } = await import('../src/services/media/mediaHub.js');
  const sentToAgent: Array<{ deviceId: string; payload: any }> = [];
  mediaHub.registerCommandSender((deviceId, payload) => {
    sentToAgent.push({ deviceId, payload });
    return true;
  });

  const sid = 'sess-h264-rec-gate';
  mediaHub.createMediaSession({
    sessionId: sid,
    deviceId: 'dev-h264-rec',
    mode: 'interactive',
    technician: 'tech_rec',
    ownerUserId: 'usr-tech-rec',
    recordingEnabled: true
  });
  sentToAgent.length = 0;

  try {
    // Delta frame while waiting to start H.264 FFmpeg does NOT count as recorded and requests a keyframe
    const deltaAu = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x41, 0x9a, 0x01]);
    mediaHub.handleAgentH264Frame(sid, 1280, 720, false, 100, deltaAu);
    const sess = mediaHub.getSession(sid) as any;
    assert.equal(sess.waitingForH264KeyframeForRec, true);
    assert.equal(sess.ffmpegProc || null, null);
    assert.equal(sess.recordedFrames, 0);
    assert.ok(sentToAgent.some((m) => m.payload?.type === 'request_keyframe'));
  } finally {
    await mediaHub.closeMediaSession(sid, 'test cleanup');
  }
});

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import { spawn, type ChildProcess } from 'node:child_process';
import { io as createSocketClient, type Socket } from 'socket.io-client';
import {
  getAutoContrastMessageTextColor,
  resolveReadableNameColor,
  resolveReadableStatusColor
} from '../src/constants/themeStyles';

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForServerReady(baseUrl: string, child: ChildProcess, timeoutMs = 25000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`StatusColor test server exited prematurely with code ${child.exitCode}`);
    }
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.status === 200) return;
    } catch {
      // booting
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/health`);
}

function waitForEvent<T = Record<string, unknown>>(
  socket: Socket,
  event: string,
  predicate: (payload: T) => boolean = () => true,
  timeoutMs = 12000
): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      socket.off(event, handler);
      reject(new Error(`Timed out waiting for socket event "${event}" after ${timeoutMs}ms`));
    }, timeoutMs);

    const handler = (payload: T) => {
      try {
        if (!predicate(payload)) return;
        clearTimeout(timer);
        socket.off(event, handler);
        resolve(payload);
      } catch (err) {
        clearTimeout(timer);
        socket.off(event, handler);
        reject(err);
      }
    };
    socket.on(event, handler);
  });
}

async function connectSocket(baseUrl: string, cookieHeader?: string): Promise<Socket> {
  const socket = createSocketClient(baseUrl, {
    transports: ['websocket'],
    reconnection: false,
    forceNew: true,
    timeout: 8000,
    ...(cookieHeader ? { extraHeaders: { cookie: cookieHeader } } : {})
  });
  await new Promise<void>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Socket connect timeout')), 8000);
    socket.once('connect', () => {
      clearTimeout(t);
      resolve();
    });
    socket.once('connect_error', (err) => {
      clearTimeout(t);
      reject(err);
    });
  });
  return socket;
}

async function exchangeCookie(baseUrl: string, cookieGrant?: string): Promise<string> {
  assert.ok(cookieGrant, 'Expected cookieGrant on loginSuccess');
  const exchangeRes = await fetch(`${baseUrl}/api/auth/session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: baseUrl },
    body: JSON.stringify({ grant: cookieGrant })
  });
  assert.equal(exchangeRes.status, 200);
  const setCookies = exchangeRes.headers.getSetCookie ? exchangeRes.headers.getSetCookie() : [];
  return setCookies.map((c) => c.split(';')[0]).join('; ');
}

test('resolveReadableStatusColor preserves exact chosen colors without luminance checks', () => {
  assert.equal(resolveReadableStatusColor(undefined, false), undefined);
  assert.equal(resolveReadableStatusColor('', true), undefined);
  assert.equal(resolveReadableStatusColor('   ', false), undefined);
  assert.equal(resolveReadableStatusColor('transparent', true), undefined);
  assert.equal(resolveReadableStatusColor('inherit', false), undefined);

  // All chosen colors stay untouched regardless of light/dark surface
  assert.equal(resolveReadableStatusColor('#38bdf8', false), '#38bdf8');
  assert.equal(resolveReadableStatusColor('#2563eb', true), '#2563eb');
  assert.equal(resolveReadableStatusColor('#059669', true), '#059669');
  assert.equal(resolveReadableStatusColor('#00ff00', true), '#00ff00');
  assert.equal(resolveReadableStatusColor('#fcd34d', false), '#fcd34d');
  assert.equal(resolveReadableStatusColor('#ffffff', true), '#ffffff');
  assert.equal(resolveReadableStatusColor('#f8fafc', true), '#f8fafc');
  assert.equal(resolveReadableStatusColor('#000000', false), '#000000');
  assert.equal(resolveReadableStatusColor('#0f172a', false), '#0f172a');
});

test('getAutoContrastMessageTextColor preserves exact user textColor choices without luminance checks', () => {
  // On dark bubbles, all chosen colors (including dark hues, green, yellow, blue, black) stay exact
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#2563eb', isMe: true, isNight: true }), '#2563eb');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#dc2626', isMe: false, isNight: true }), '#dc2626');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#d97706', isMe: true, isNight: true }), '#d97706');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#9333ea', isMe: false, isNight: true }), '#9333ea');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#0000ff', isMe: true, isNight: true }), '#0000ff');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#000000', isMe: true, isNight: true }), '#000000');

  // On light bubbles, bright greens, yellows, cyans, whites, and all custom colors stay exact
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#00ff00', isMe: true, isNight: false }), '#00ff00');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#22c55e', isMe: false, isNight: false }), '#22c55e');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#4ade80', isMe: true, isNight: false }), '#4ade80');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#facc15', isMe: false, isNight: false }), '#facc15');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#22d3ee', isMe: false, isNight: false }), '#22d3ee');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#2563eb', isMe: false, isNight: false }), '#2563eb');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#b45309', isMe: false, isNight: false }), '#b45309');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '#ffffff', isMe: false, isNight: false }), '#ffffff');

  // Empty/transparent textColor still falls back to auto theme contrast
  assert.equal(getAutoContrastMessageTextColor({ textColor: '', isMe: false, isNight: false }), '#000000');
  assert.equal(getAutoContrastMessageTextColor({ textColor: '', isMe: false, isNight: true }), '#ffffff');
  assert.equal(getAutoContrastMessageTextColor({ textColor: 'transparent', isMe: false, isNight: false }), '#000000');

  // Explicit viewer high-contrast accessibility toggle still applies when enabled
  assert.equal(
    getAutoContrastMessageTextColor({ textColor: '#22c55e', isMe: false, isNight: false, forceHighContrast: true }),
    '#000000'
  );
});

test('resolveReadableNameColor returns exact chosen nameColor without luminance checks', () => {
  assert.equal(resolveReadableNameColor(undefined, false), undefined);
  assert.equal(resolveReadableNameColor('', true), undefined);
  assert.equal(resolveReadableNameColor('transparent', true), undefined);
  assert.equal(resolveReadableNameColor('#2563eb', true), '#2563eb');
  assert.equal(resolveReadableNameColor('#00ff00', true), '#00ff00');
  assert.equal(resolveReadableNameColor('#ffffff', true), '#ffffff');
  assert.equal(resolveReadableNameColor('#0f172a', false), '#0f172a');
});

test('registerChatSocketEvents guards self-only style state updates with matchName', () => {
  const source = fs.readFileSync(path.join(process.cwd(), 'src/services/registerChatSocketEvents.ts'), 'utf8');
  assert.match(
    source,
    /if\s*\(matchName\(currentUserRef\.current\?\.username\)\)\s*\{[\s\S]*setSettingNameColor[\s\S]*setSettingTextColor[\s\S]*setSettingStatusColor/
  );
});

test('statusColor end-to-end persistence, broadcast, reset, and session restore', async (t) => {
  const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'falcon-status-color-test-'));
  const uploadsDir = path.join(tmpDataDir, 'uploads');
  const backupsDir = path.join(tmpDataDir, 'backups');
  fs.mkdirSync(uploadsDir, { recursive: true });
  fs.mkdirSync(backupsDir, { recursive: true });

  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const tsxCli = path.resolve(process.cwd(), 'node_modules/tsx/dist/cli.mjs');

  const child = spawn(process.execPath, [tsxCli, 'server.ts'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      NODE_ENV: 'production',
      DISABLE_HMR: 'true',
      DATA_DIR: tmpDataDir,
      UPLOADS_DIR: uploadsDir,
      BACKUPS_DIR: backupsDir,
      ALLOW_EPHEMERAL_LOCAL_FALLBACK: 'true',
      MONGODB_URI: '',
      MONGO_URL: '',
      CLOUD_REST_URL: '',
      REDIS_URL: '',
      GEMINI_API_KEY: '',
      ADMIN_PASSWORD: 'TestAdminPassword_123!',
      SESSION_SECRET: 'test-session-secret-status-color-suite'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  const childLogs: string[] = [];
  child.stdout?.on('data', (c) => childLogs.push(String(c)));
  child.stderr?.on('data', (c) => childLogs.push(String(c)));

  const sockets: Socket[] = [];
  try {
    await waitForServerReady(baseUrl, child);
    t.diagnostic('server ready');

    const sA = await connectSocket(baseUrl);
    sockets.push(sA);
    const loginAPromise = waitForEvent<{ cookieGrant?: string; user: Record<string, unknown> }>(sA, 'loginSuccess');
    sA.emit('joinRoom', {
      username: 'StatusMemberA',
      loginType: 'register',
      password: 'Password123!',
      flag: '🇾🇪',
      deviceFingerprint: 'fp-status-a',
      room: 'الغرفة العامة'
    });
    const loginA = await loginAPromise;
    assert.equal(loginA.user.username, 'StatusMemberA');
    const cookieHeaderA = await exchangeCookie(baseUrl, loginA.cookieGrant);
    t.diagnostic('logged in A');

    const sB = await connectSocket(baseUrl);
    sockets.push(sB);
    const loginBPromise = waitForEvent(sB, 'loginSuccess');
    sB.emit('joinRoom', {
      username: 'StatusObserverB',
      loginType: 'visitor',
      flag: '🇸🇦',
      deviceFingerprint: 'fp-status-b',
      room: 'الغرفة العامة'
    });
    await loginBPromise;
    t.diagnostic('logged in B');

    // Subscribe B to allRegisteredMembers so server pushes updates
    const initialRegPromise = waitForEvent<Array<Record<string, unknown>>>(sB, 'allRegisteredMembers');
    sB.emit('getRegisteredMembers', {});
    await initialRegPromise;
    t.diagnostic('subscribed B to reg members');

    // 1. Update statusColor live via updateUserStyle -> observer receives userStyleUpdated + allRegisteredMembers
    const bStylePromise = waitForEvent<Record<string, unknown>>(
      sB,
      'userStyleUpdated',
      (d) => d.username === 'StatusMemberA' && d.statusColor === '#38bdf8'
    );
    const bRegUpdatedPromise = waitForEvent<Array<Record<string, unknown>>>(
      sB,
      'allRegisteredMembers',
      (list) => Array.isArray(list) && list.some((m) => m.username === 'StatusMemberA' && m.statusColor === '#38bdf8')
    );
    sA.emit('updateUserStyle', { statusColor: '#38bdf8', silent: true });
    const styleEvent1 = await bStylePromise;
    assert.equal(styleEvent1.statusColor, '#38bdf8');
    await bRegUpdatedPromise;
    t.diagnostic('step 1 ok');

    // 2. Update statusQuote + statusColor + nameColor + textColor via updateProfile
    const aProfilePromise = waitForEvent<{ user: Record<string, unknown> }>(
      sA,
      'profileUpdated',
      (p) => p.user?.statusColor === '#fcd34d' && p.user?.statusQuote === 'حالة ذهبية مميزة'
    );
    const bStylePromise2 = waitForEvent<Record<string, unknown>>(
      sB,
      'userStyleUpdated',
      (d) => d.username === 'StatusMemberA' && d.statusColor === '#fcd34d'
    );
    sA.emit('updateProfile', {
      statusQuote: 'حالة ذهبية مميزة',
      statusColor: '#fcd34d',
      nameColor: '#2563eb',
      textColor: '#059669',
      silent: true
    });
    const profRes = await aProfilePromise;
    assert.equal(profRes.user.nameColor, '#2563eb');
    assert.equal(profRes.user.textColor, '#059669');
    assert.equal(profRes.user.statusColor, '#fcd34d');
    await bStylePromise2;
    t.diagnostic('step 2 ok');

    // 3. Reconnect with a fresh socket + session cookie and verify sessionRestored preserves statusColor
    sA.disconnect();
    await new Promise((r) => setTimeout(r, 200));

    const sA2 = await connectSocket(baseUrl, cookieHeaderA);
    sockets.push(sA2);
    const restorePromise = waitForEvent<{ user: Record<string, unknown> }>(sA2, 'sessionRestored');
    sA2.emit('restoreSession', {
      username: 'StatusMemberA',
      room: 'الغرفة العامة',
      deviceFingerprint: 'fp-status-a'
    });
    const restored = await restorePromise;
    assert.equal(restored.user.statusColor, '#fcd34d');
    assert.equal(restored.user.statusQuote, 'حالة ذهبية مميزة');
    t.diagnostic('step 3 ok');

    // 4. Reset statusColor + nameColor back to auto ('') via updateProfile and confirm it persists cleared
    const clearProfilePromise = waitForEvent<{ user: Record<string, unknown> }>(
      sA2,
      'profileUpdated',
      (p) => p.user?.statusColor === undefined && p.user?.nameColor === undefined
    );
    const bClearStylePromise = waitForEvent<Record<string, unknown>>(
      sB,
      'userStyleUpdated',
      (d) => d.username === 'StatusMemberA' && d.statusColor === '' && d.nameColor === ''
    );
    sA2.emit('updateProfile', {
      statusColor: '',
      nameColor: '',
      silent: true
    });
    await Promise.all([clearProfilePromise, bClearStylePromise]);
    t.diagnostic('step 4 ok');

    // Verify allRegisteredMembers cleared statusColor as well
    const regAfterClearPromise = waitForEvent<Array<Record<string, unknown>>>(sB, 'allRegisteredMembers');
    sB.emit('getRegisteredMembers', {});
    const regAfterClear = await regAfterClearPromise;
    const memberARow = regAfterClear.find((m) => m.username === 'StatusMemberA');
    assert.ok(memberARow, 'StatusMemberA should exist in allRegisteredMembers');
    assert.equal(memberARow.statusColor, undefined);

    // 5. Verify setting a nameGradient then switching to solid nameColor clears nameGradient live and attaches colors to Private Messages
    const bGradPromise = waitForEvent<Record<string, unknown>>(
      sB,
      'userStyleUpdated',
      (d) => d.username === 'StatusMemberA' && d.nameGradient === 'linear-gradient(90deg, #fbbf24, #fef08a)'
    );
    sA2.emit('updateUserStyle', { nameGradient: 'linear-gradient(90deg, #fbbf24, #fef08a)', silent: true });
    await bGradPromise;

    const bSolidOverridePromise = waitForEvent<Record<string, unknown>>(
      sB,
      'userStyleUpdated',
      (d) => d.username === 'StatusMemberA' && d.nameColor === '#dc2626' && d.textColor === '#2563eb' && d.nameGradient === ''
    );
    sA2.emit('updateUserStyle', { nameColor: '#dc2626', textColor: '#2563eb', nameGradient: '', silent: true });
    const clearedGradEvent = await bSolidOverridePromise;
    assert.equal(clearedGradEvent.nameGradient, '');

    const bPmPromise = waitForEvent<Record<string, unknown>>(
      sB,
      'newPrivateMessage',
      (pm) => pm.fromUsername === 'StatusMemberA' && pm.text === 'رسالة خاصة ملونة'
    );
    sA2.emit('privateMessage', {
      toId: sB.id || '',
      toUsername: 'StatusObserverB',
      text: 'رسالة خاصة ملونة'
    });
    const receivedPm = await bPmPromise;
    assert.equal(receivedPm.fromNameColor, '#dc2626');
    assert.equal(receivedPm.fromTextColor, '#2563eb');
    assert.equal(receivedPm.fromNameGradient, undefined);
    t.diagnostic('step 5 ok');

    // 6. Save personal preferences & colors via updateUserPreferences, then post + comment on Wall and check lobby payloads
    const prefSavedPromise = waitForEvent<Record<string, unknown>>(
      sA2,
      'preferencesSaved',
      (p) => p.theme === 'ocean-deep' && p.nameColor === '#7c3aed' && p.uiScalePercent === 85
    );
    sA2.emit('updateUserPreferences', {
      theme: 'ocean-deep',
      fontFamily: 'cairo',
      fontWeight: 'bold',
      wallpaper: 'stars',
      bubbleStyle: 'glass',
      fontSize: 'lg',
      uiScalePercent: 85,
      nameColor: '#7c3aed',
      textColor: '#0284c7',
      statusColor: '#10b981',
      nameGradient: 'linear-gradient(90deg, #ec4899, #8b5cf6)',
      silent: true
    });
    await prefSavedPromise;

    const wallAddedPromise = waitForEvent<Record<string, unknown>>(
      sB,
      'wallPostAdded',
      (p) => p.username === 'StatusMemberA' && p.text === 'منشور حائط ملون للاختبار'
    );
    sA2.emit('newWallPost', { text: 'منشور حائط ملون للاختبار', category: 'quick' });
    const wallPost = await wallAddedPromise;
    assert.equal(wallPost.nameColor, '#7c3aed');
    assert.equal(wallPost.textColor, '#0284c7');
    assert.equal(wallPost.nameGradient, 'linear-gradient(90deg, #ec4899, #8b5cf6)');

    const wallCommentPromise = waitForEvent<Record<string, unknown>>(
      sB,
      'wallPostUpdated',
      (p) => p.id === wallPost.id && Array.isArray(p.comments) && p.comments.length === 1
    );
    sA2.emit('addWallComment', { postId: String(wallPost.id), text: 'تعليق ملون على الحائط' });
    const wallAfterComment = await wallCommentPromise;
    const commentObj = (wallAfterComment.comments as Array<Record<string, unknown>>)[0];
    assert.equal(commentObj.nameColor, '#7c3aed');
    assert.equal(commentObj.textColor, '#0284c7');
    assert.equal(commentObj.nameGradient, 'linear-gradient(90deg, #ec4899, #8b5cf6)');

    // Check lobby initialRoster carries nameColor + nameGradient on users and recentLogins, and getRegisteredMembers returns them too
    const regColoredPromise = waitForEvent<Array<Record<string, unknown>>>(sB, 'allRegisteredMembers');
    sB.emit('getRegisteredMembers', {});
    const regColored = await regColoredPromise;
    const coloredRegRow = regColored.find((m) => m.username === 'StatusMemberA');
    assert.ok(coloredRegRow, 'StatusMemberA should exist in allRegisteredMembers');
    assert.equal(coloredRegRow.nameColor, '#7c3aed');
    assert.equal(coloredRegRow.statusColor, '#10b981');
    assert.equal(coloredRegRow.nameGradient, 'linear-gradient(90deg, #ec4899, #8b5cf6)');

    const lobbySocket = createSocketClient(baseUrl, {
      transports: ['websocket'],
      reconnection: false,
      forceNew: true,
      timeout: 8000
    });
    sockets.push(lobbySocket);
    const rosterPromise = waitForEvent<{
      users?: Array<Record<string, unknown>>;
      recentLogins?: Array<Record<string, unknown>>;
    }>(lobbySocket, 'initialRoster');
    const syncData = await rosterPromise;
    const lobbyOnlineA = (syncData.users || []).find((u) => u.username === 'StatusMemberA');
    assert.ok(lobbyOnlineA, 'StatusMemberA should appear in lobby initialRoster.users');
    assert.equal(lobbyOnlineA.nameColor, '#7c3aed');
    assert.equal(lobbyOnlineA.statusColor, '#10b981');
    assert.equal(lobbyOnlineA.nameGradient, 'linear-gradient(90deg, #ec4899, #8b5cf6)');
    const lobbyRecentA = (syncData.recentLogins || []).find((r) => r.username === 'StatusMemberA');
    assert.ok(lobbyRecentA, 'StatusMemberA should appear in lobby initialRoster.recentLogins');
    assert.equal(lobbyRecentA.nameColor, '#7c3aed');
    assert.equal(lobbyRecentA.nameGradient, 'linear-gradient(90deg, #ec4899, #8b5cf6)');
    lobbySocket.disconnect();
    t.diagnostic('step 6 ok');

    // 7. Simulate logging in from a completely different phone (no cookies, fresh fingerprint) and confirm all colors + preferences persist
    sA2.disconnect();
    await new Promise((r) => setTimeout(r, 200));

    const sAPhone2 = await connectSocket(baseUrl);
    sockets.push(sAPhone2);
    const phone2LoginPromise = waitForEvent<{ user: Record<string, unknown> }>(sAPhone2, 'loginSuccess');
    sAPhone2.emit('joinRoom', {
      username: 'StatusMemberA',
      loginType: 'member',
      password: 'Password123!',
      flag: '🇾🇪',
      deviceFingerprint: 'fp-phone-2-brand-new',
      room: 'الغرفة العامة'
    });
    const phone2Login = await phone2LoginPromise;
    assert.equal(phone2Login.user.nameColor, '#7c3aed');
    assert.equal(phone2Login.user.textColor, '#0284c7');
    assert.equal(phone2Login.user.statusColor, '#10b981');
    assert.equal(phone2Login.user.nameGradient, 'linear-gradient(90deg, #ec4899, #8b5cf6)');
    assert.equal(phone2Login.user.theme, 'ocean-deep');
    assert.equal(phone2Login.user.fontFamily, 'cairo');
    assert.equal(phone2Login.user.fontWeight, 'bold');
    assert.equal(phone2Login.user.wallpaper, 'stars');
    assert.equal(phone2Login.user.bubbleStyle, 'glass');
    assert.equal(phone2Login.user.fontSize, 'lg');
    assert.equal(phone2Login.user.uiScalePercent, 85);
    t.diagnostic('step 7 ok');

    // 8. Save PM folder lists (pin/mute/archive), privacy/battery flags, ignored users, and starred messages; verify cross-device sync on Phone 3, clear ignored, and guest reset
    const prefFolderPromise = waitForEvent<Record<string, unknown>>(
      sAPhone2,
      'preferencesSaved',
      (p) => Array.isArray(p.pmPinnedUsers) && Array.isArray(p.pmMutedUsers) && Array.isArray(p.pmArchivedUsers)
    );
    sAPhone2.emit('updateUserPreferences', {
      batterySaver: true,
      hideTypingAndRead: true,
      pmPrivacyMode: 'friends',
      entranceEffectEnabled: false,
      liveGiftOverlayEnabled: false,
      pmPinnedUsers: ['FriendPin1', 'friendpin1', 'FriendPin2'],
      pmMutedUsers: ['MutedOne'],
      pmArchivedUsers: ['ArchivedOne'],
      silent: true
    });
    await prefFolderPromise;

    sAPhone2.emit('updateIgnoredUsers', { ignoredUsers: ['IgnoredAlpha', 'IgnoredBeta'] });
    sAPhone2.emit('updateStarredMessages', {
      starredMessages: [{ id: 'star-1', username: 'StatusObserverB', text: 'رسالة محفوظة', time: '09:30' }]
    });
    await new Promise((r) => setTimeout(r, 150));

    sAPhone2.disconnect();
    await new Promise((r) => setTimeout(r, 200));

    const sAPhone3 = await connectSocket(baseUrl);
    sockets.push(sAPhone3);
    const phone3LoginPromise = waitForEvent<{ user: Record<string, unknown> }>(sAPhone3, 'loginSuccess');
    const phone3SyncPromise = waitForEvent<Record<string, unknown>>(sAPhone3, 'userMemberDataSync');
    sAPhone3.emit('joinRoom', {
      username: 'StatusMemberA',
      loginType: 'member',
      password: 'Password123!',
      flag: '🇾🇪',
      deviceFingerprint: 'fp-phone-3-brand-new',
      room: 'الغرفة العامة'
    });
    const [phone3Login, phone3Sync] = await Promise.all([phone3LoginPromise, phone3SyncPromise]);
    assert.equal(phone3Login.user.batterySaver, true);
    assert.equal(phone3Login.user.hideTypingAndRead, true);
    assert.equal(phone3Login.user.pmPrivacyMode, 'friends');
    assert.equal(phone3Login.user.entranceEffectEnabled, false);
    assert.equal(phone3Login.user.liveGiftOverlayEnabled, false);
    assert.deepEqual(phone3Sync.pmPinnedUsers, ['FriendPin1', 'FriendPin2']);
    assert.deepEqual(phone3Sync.pmMutedUsers, ['MutedOne']);
    assert.deepEqual(phone3Sync.pmArchivedUsers, ['ArchivedOne']);
    assert.deepEqual(phone3Sync.ignoredUsers, ['IgnoredAlpha', 'IgnoredBeta']);
    assert.equal((phone3Sync.starredMessages as Array<Record<string, unknown>>).length, 1);
    assert.equal((phone3Sync.starredMessages as Array<Record<string, unknown>>)[0].id, 'star-1');

    // Clear ignored users and verify it persists cleared across devices
    sAPhone3.emit('updateIgnoredUsers', { ignoredUsers: [] });
    await new Promise((r) => setTimeout(r, 150));
    sAPhone3.disconnect();
    await new Promise((r) => setTimeout(r, 200));

    const sAPhone4 = await connectSocket(baseUrl);
    sockets.push(sAPhone4);
    const phone4SyncPromise = waitForEvent<Record<string, unknown>>(sAPhone4, 'userMemberDataSync');
    sAPhone4.emit('joinRoom', {
      username: 'StatusMemberA',
      loginType: 'member',
      password: 'Password123!',
      flag: '🇾🇪',
      deviceFingerprint: 'fp-phone-4-brand-new',
      room: 'الغرفة العامة'
    });
    const phone4Sync = await phone4SyncPromise;
    assert.deepEqual(phone4Sync.ignoredUsers, []);

    // Guest login emits clean empty userMemberDataSync
    const sGuest = await connectSocket(baseUrl);
    sockets.push(sGuest);
    const guestSyncPromise = waitForEvent<Record<string, unknown>>(sGuest, 'userMemberDataSync');
    sGuest.emit('joinRoom', {
      username: 'GuestCleanCheck',
      loginType: 'visitor',
      flag: '🇸🇦',
      deviceFingerprint: 'fp-guest-clean',
      room: 'الغرفة العامة'
    });
    const guestSync = await guestSyncPromise;
    assert.deepEqual(guestSync.ignoredUsers, []);
    assert.deepEqual(guestSync.pmPinnedUsers, []);
    assert.deepEqual(guestSync.pmMutedUsers, []);
    assert.deepEqual(guestSync.pmArchivedUsers, []);
    assert.deepEqual(guestSync.starredMessages, []);
    t.diagnostic('step 8 ok');
  } catch (err) {
    t.diagnostic(`Child logs tail:\n${childLogs.join('').slice(-1500)}`);
    throw err;
  } finally {
    for (const s of sockets) {
      try {
        s.disconnect();
      } catch {}
    }
    child.kill('SIGTERM');
    await new Promise<void>((resolve) => {
      const t = setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {}
        resolve();
      }, 3000);
      child.once('exit', () => {
        clearTimeout(t);
        resolve();
      });
    });
    fs.rmSync(tmpDataDir, { recursive: true, force: true });
  }
});

test('registerChatSocketEvents protects personal appearance preferences and isolates account state', () => {
  const srcPath = path.join(process.cwd(), 'src/services/registerChatSocketEvents.ts');
  const src = fs.readFileSync(srcPath, 'utf8');
  assert.match(src, /!curUsr\?\.theme/);
  assert.match(src, /!curUsr\?\.fontFamily/);
  assert.match(src, /!curUsr\?\.fontWeight/);
  assert.match(src, /!curUsr\?\.wallpaper/);
  assert.match(src, /!curUsr\?\.bubbleStyle/);
  assert.match(src, /readDeltaCache/);
  assert.match(src, /setPmPinnedUsers/);
  assert.match(src, /setPmMutedUsers/);
  assert.match(src, /setPmArchivedUsers/);
  assert.match(src, /setBatterySaver\(Boolean\(user\.batterySaver\)\)/);
  assert.match(src, /setHideTypingAndRead\(Boolean\(user\.hideTypingAndRead\)\)/);

  const appSrc = fs.readFileSync(path.join(process.cwd(), 'src/App.tsx'), 'utf8');
  assert.match(appSrc, /ch_battery_saver/);
  assert.match(appSrc, /handleSetPmPinnedUsers/);
  assert.match(appSrc, /socket\?\.emit\('updateIgnoredUsers', \{ ignoredUsers: \[\] \}\)/);
});

test('chat typing composers use theme fieldText color instead of member settingTextColor', () => {
  const roomComposerSrc = fs.readFileSync(path.join(process.cwd(), 'src/components/RoomChatComposer.tsx'), 'utf8');
  assert.doesNotMatch(roomComposerSrc, /settingTextColor/);
  assert.doesNotMatch(roomComposerSrc, /style=\{\{\s*color:/);
  assert.match(roomComposerSrc, /curTheme\.fieldText/);

  const pmComposerSrc = fs.readFileSync(path.join(process.cwd(), 'src/components/PmChatComposer.tsx'), 'utf8');
  assert.doesNotMatch(pmComposerSrc, /settingTextColor/);
  assert.doesNotMatch(pmComposerSrc, /style=\{\{\s*color:/);
  assert.match(pmComposerSrc, /curTheme\.fieldText/);
});

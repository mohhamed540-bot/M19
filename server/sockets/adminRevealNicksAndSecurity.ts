import type { Socket } from 'socket.io';
import type {
  ChatRoom,
  ConnectedUser,
  LikesThresholdSettings,
  MessageRetentionLimits,
  ServerSecuritySettings,
  StaffMemo,
  UserSession
} from '../../server.ts';
import type { ChatQualitySettings } from '../../src/types/chat.ts';
import { dataManager } from '../data/dataAdapter.ts';
import {
  areFingerprintsFromSameDevice,
  getCrossBrowserHwId,
  getHardwareCore,
  getPersistentUid,
  parseFingerprintComponents
} from '../security/deviceFingerprint.ts';
import { clampChatQualitySettings } from '../../src/utils/networkQualityEngine.ts';
import type { AdminModerationDeps } from './adminModerationTypes.ts';

export function attachAdminSecurityAndRoomSettingsHandlers(socket: Socket, deps: AdminModerationDeps) {
  const {
    io,
    clientIp,
    WAITING_ROOM_ID,
    users,
    registeredMembers,
    activeSessions,
    usernameToSessionMap,
    bannedUsers,
    bannedIps,
    bannedRecords,
    jailedRecords,
    mutedRecords,
    kickedCooldownMap,
    ipToAccountsMap,
    ipToFingerprintMap,
    ipToDeviceMap,
    ipToCountryMap,
    fingerprintToAccountsMap,
    chatRooms,
    filterAlerts,
    messageRetentionLimits
  } = deps;

  const executeRevealNicks = (admin: ConnectedUser | undefined, targetUsername: string) => {
    if (!admin || (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canRevealNicks'))) {
      socket.emit('systemAlert', 'كشف النكات محصور بمدير النظام والمشرفين المصرح لهم.');
      return;
    }

    const cleanTargetName = (targetUsername || '').trim();
    if (!cleanTargetName) return;
    const lowerTarget = cleanTargetName.toLowerCase();

    const targetUser =
      users.find((u) => u.username.toLowerCase() === lowerTarget) ||
      users.find((u) => (u.displayName || '').trim().toLowerCase() === lowerTarget);

    const regFound =
      deps.getRegisteredMember(cleanTargetName) ||
      (targetUser ? deps.getRegisteredMember(targetUser.username) : null) ||
      deps.getRegisteredMemberByDisplayName(cleanTargetName) ||
      deps.getRegisteredMemberByOriginalUsername(cleanTargetName);

    const regKey = regFound?.key;
    const regMember = regFound?.member;
    const resolvedLoginUsername = regKey || targetUser?.username || cleanTargetName;
    const resolvedOriginalUsername = regMember?.originalUsername || regKey || targetUser?.username || cleanTargetName;
    const resolvedDisplayName = targetUser?.displayName || regMember?.displayName || resolvedLoginUsername;
    const lowerResolved = resolvedLoginUsername.toLowerCase();
    const lowerOriginal = resolvedOriginalUsername.toLowerCase();

    const sessionMatch = Array.from(activeSessions.values()).find(
      (s) =>
        s.user?.username?.toLowerCase() === lowerResolved ||
        s.user?.username?.toLowerCase() === lowerTarget ||
        s.user?.username?.toLowerCase() === lowerOriginal
    );

    const discoveredIps = new Set<string>();
    const addIpIfValid = (candidate?: string) => {
      if (!candidate) return;
      const trimmed = candidate.trim();
      if (!trimmed || trimmed === '192.168.1.100' || trimmed.toLowerCase() === 'unknown') return;
      discoveredIps.add(trimmed);
    };

    addIpIfValid(targetUser?.ipAddress);
    addIpIfValid(targetUser?.ip);
    addIpIfValid(regMember?.ipAddress);
    if (Array.isArray(regMember?.ipHistory)) {
      regMember.ipHistory.forEach((ip) => addIpIfValid(ip));
    }
    addIpIfValid(sessionMatch?.user?.ipAddress);
    addIpIfValid(sessionMatch?.user?.ip);

    for (const [ip, nicks] of ipToAccountsMap.entries()) {
      if (
        Array.from(nicks).some((n) => {
          const ln = n.toLowerCase();
          return ln === lowerTarget || ln === lowerResolved || ln === lowerOriginal;
        })
      ) {
        addIpIfValid(ip);
      }
    }

    for (const record of bannedRecords.values()) {
      const lr = record.username.toLowerCase();
      if ((lr === lowerTarget || lr === lowerResolved || lr === lowerOriginal) && record.ip) {
        addIpIfValid(record.ip);
      }
    }
    for (const record of jailedRecords.values()) {
      const lr = record.username.toLowerCase();
      if ((lr === lowerTarget || lr === lowerResolved || lr === lowerOriginal) && record.ip) {
        addIpIfValid(record.ip);
      }
    }

    const ipHistoryList = Array.from(discoveredIps);
    let primaryIp = targetUser?.ipAddress || regMember?.ipAddress || (ipHistoryList.length > 0 ? ipHistoryList[0] : '');
    if (!primaryIp || primaryIp === '192.168.1.100') {
      primaryIp = ipHistoryList.length > 0 ? ipHistoryList[0] : 'غير مسجل';
    }

    const accountsSet = new Set<string>();
    const canonicalAccountKey = (rawNick: string): string => {
      const trimmed = (rawNick || '').trim();
      if (!trimmed) return trimmed;
      const byKey = deps.getRegisteredMember(trimmed);
      if (byKey) return byKey.key;
      const byOrig = deps.getRegisteredMemberByOriginalUsername(trimmed);
      if (byOrig) return byOrig.key;
      return trimmed;
    };
    const addDiscoveredAccount = (rawNick: string) => {
      const canonical = canonicalAccountKey(rawNick);
      if (canonical) accountsSet.add(canonical);
    };
    addDiscoveredAccount(resolvedLoginUsername);

    ipHistoryList.forEach((ip) => {
      const mappedNicks = ipToAccountsMap.get(ip);
      if (mappedNicks) {
        mappedNicks.forEach((nick) => addDiscoveredAccount(nick));
      }
      for (const [mName, mData] of Object.entries(registeredMembers)) {
        if (mData.ipAddress === ip || (Array.isArray(mData.ipHistory) && mData.ipHistory.includes(ip))) {
          addDiscoveredAccount(mName);
        }
      }
      users.forEach((u) => {
        if (u.ipAddress === ip || u.ip === ip) {
          addDiscoveredAccount(u.username);
        }
      });
    });

    const candidateFps = new Set<string>();
    const addCandidateFp = (f?: string) => {
      if (!f) return;
      const t = f.trim();
      if (t && t !== 'FP-DEV-STANDARD') candidateFps.add(t);
    };

    addCandidateFp(targetUser?.deviceFingerprint);
    addCandidateFp(regMember?.deviceFingerprint);
    if (Array.isArray(regMember?.fingerprintHistory)) {
      regMember.fingerprintHistory.forEach((f) => addCandidateFp(f));
    }
    addCandidateFp(sessionMatch?.user?.deviceFingerprint);
    if (primaryIp && primaryIp !== 'غير مسجل') {
      addCandidateFp(ipToFingerprintMap.get(primaryIp));
    }

    const resolvedFingerprint =
      targetUser?.deviceFingerprint ||
      regMember?.deviceFingerprint ||
      Array.from(candidateFps)[0] ||
      (primaryIp && primaryIp !== 'غير مسجل' ? ipToFingerprintMap.get(primaryIp) : undefined) ||
      'FP-DEV-STANDARD';

    const accountMatchReasons: Record<string, string> = {};
    const recordMatchReason = (rawNick: string, reason: string) => {
      const canonical = canonicalAccountKey(rawNick);
      if (canonical && !accountMatchReasons[canonical]) {
        accountMatchReasons[canonical] = reason;
      }
    };

    if (candidateFps.size > 0) {
      candidateFps.forEach((fpItem) => {
        const targetUid = getPersistentUid(fpItem);
        const targetCore = getHardwareCore(fpItem);
        const targetCrossHw = getCrossBrowserHwId(fpItem);
        const comps = parseFingerprintComponents(fpItem);

        const directMapped = fingerprintToAccountsMap.get(fpItem);
        if (directMapped) {
          directMapped.forEach((nick) => {
            addDiscoveredAccount(nick);
            recordMatchReason(nick, 'بصمة الهاتف متطابقة 100%');
          });
        }
        if (targetUid) {
          const uidMapped = fingerprintToAccountsMap.get(`UID:${targetUid}`);
          if (uidMapped) {
            uidMapped.forEach((nick) => {
              addDiscoveredAccount(nick);
              recordMatchReason(nick, 'معرف الجهاز المادي (Device UID) متطابق 100% (نفس الهاتف عبر VPN)');
            });
          }
        }
        if (targetCore) {
          const coreMapped = fingerprintToAccountsMap.get(`CORE:${targetCore}`) || fingerprintToAccountsMap.get(targetCore);
          if (coreMapped) {
            coreMapped.forEach((nick) => {
              addDiscoveredAccount(nick);
              recordMatchReason(nick, 'تطابق عتاد الهاتف الداخلي (Hardware Core) حتى مع اختلاف IP');
            });
          }
        }
        if (targetCrossHw && targetCrossHw !== 'hwerr') {
          const hwMapped = fingerprintToAccountsMap.get(`HW:${targetCrossHw}`);
          if (hwMapped) {
            hwMapped.forEach((nick) => {
              addDiscoveredAccount(nick);
              recordMatchReason(nick, 'تطابق بصمة العتاد العابرة للمتصفحات (Cross-Browser HW)');
            });
          }
        }
        if (comps && comps.webglHash && comps.audioHash && comps.webglHash !== 'wglerr' && comps.audioHash !== 'auderr') {
          const hwFullMapped = fingerprintToAccountsMap.get(`HARDWARE:${comps.os}_${comps.cores}_${comps.webglHash}_${comps.audioHash}`);
          if (hwFullMapped) {
            hwFullMapped.forEach((nick) => {
              addDiscoveredAccount(nick);
              recordMatchReason(nick, 'تطابق كامل لمعالج الرسوميات (GPU) والصوت والأنوية (نفس الجهاز عبر VPN)');
            });
          }
        }

        for (const [mName, mData] of Object.entries(registeredMembers)) {
          const mFps = [mData.deviceFingerprint, ...(mData.fingerprintHistory || [])].filter(Boolean) as string[];
          for (const mf of mFps) {
            const result = areFingerprintsFromSameDevice(fpItem, mf);
            if (result.match) {
              addDiscoveredAccount(mName);
              recordMatchReason(mName, `${result.reason} (${result.confidence}%)`);
              break;
            }
          }
        }

        users.forEach((u) => {
          if (u.deviceFingerprint) {
            const result = areFingerprintsFromSameDevice(fpItem, u.deviceFingerprint);
            if (result.match) {
              addDiscoveredAccount(u.username);
              recordMatchReason(u.username, `${result.reason} (${result.confidence}%)`);
            }
          }
        });
      });
    }

    const accounts = Array.from(accountsSet);
    const memberKeysOrder = Object.keys(registeredMembers);

    const rawAccountDetails = accounts.map((acc) => {
      const mRes = deps.getRegisteredMember(acc) || deps.getRegisteredMemberByOriginalUsername(acc);
      const mKey = mRes?.key || acc;
      const mData = mRes?.member;
      const liveAcc = users.find((u) => u.username.toLowerCase() === mKey.toLowerCase());
      const accRole = liveAcc?.role || mData?.role || 'guest';
      const isGuest = accRole === 'guest';
      const isRegistered = Boolean(mData && !isGuest);
      const accOriginalUsername = mData?.originalUsername || mKey;
      const accDisplayName = liveAcc?.displayName || mData?.displayName || mKey;
      const accFlag = liveAcc?.flag || mData?.flag || '';
      const accFlagNumber = liveAcc?.flagNumber || mData?.flagNumber;
      const orderIdx = memberKeysOrder.findIndex((k) => k.toLowerCase() === mKey.toLowerCase());
      return {
        username: mKey,
        originalUsername: accOriginalUsername,
        displayName: accDisplayName,
        role: accRole,
        isGuest,
        isRegistered,
        isTarget: mKey.toLowerCase() === lowerResolved,
        isFirstRegistered: false,
        flag: accFlag,
        flagNumber: accFlagNumber,
        reason: accountMatchReasons[acc] || accountMatchReasons[mKey],
        isOnline: Boolean(liveAcc && liveAcc.presenceState !== 'offline'),
        registeredAt: mData?.registeredAt,
        _orderIdx: orderIdx === -1 ? Number.MAX_SAFE_INTEGER : orderIdx
      };
    });

    const registeredCandidates = rawAccountDetails.filter((a) => a.isRegistered);
    const poolForFirst = registeredCandidates.length > 0 ? registeredCandidates : rawAccountDetails;
    let firstAccountCandidate = poolForFirst[0];
    for (const candidate of poolForFirst) {
      const candTs = candidate.registeredAt ?? Number.MAX_SAFE_INTEGER;
      const bestTs = firstAccountCandidate.registeredAt ?? Number.MAX_SAFE_INTEGER;
      if (candTs < bestTs || (candTs === bestTs && candidate._orderIdx < firstAccountCandidate._orderIdx)) {
        firstAccountCandidate = candidate;
      }
    }
    if (firstAccountCandidate) {
      firstAccountCandidate.isFirstRegistered = true;
    }

    const accountDetails = rawAccountDetails.map(({ _orderIdx, ...rest }) => rest);

    const resolvedDevice =
      targetUser?.deviceInfo ||
      regMember?.deviceInfo ||
      (Array.isArray(regMember?.deviceHistory) && regMember.deviceHistory[regMember.deviceHistory.length - 1]) ||
      (primaryIp && primaryIp !== 'غير مسجل' ? ipToDeviceMap.get(primaryIp) : undefined) ||
      'هاتف ذكي / كمبيوتر';

    const resolvedCountry =
      targetUser?.flag ||
      regMember?.flag ||
      (primaryIp && primaryIp !== 'غير مسجل' ? ipToCountryMap.get(primaryIp) : undefined) ||
      '🇾🇪';

    const isUserOnline = !!targetUser && targetUser.presenceState !== 'offline';
    const resolvedRole = targetUser?.role || regMember?.role || 'member';
    const resolvedRoom = isUserOnline ? (targetUser?.room || 'الغرفة العامة') : 'غير متصل (أوفلاين)';
    const resolvedLastSeen = isUserOnline
      ? 'متصل الآن'
      : regMember?.lastSeen
      ? new Date(regMember.lastSeen).toLocaleString('ar-EG', { dateStyle: 'short', timeStyle: 'short' })
      : 'غير متوفر';
    const resolvedFlagNumber =
      targetUser?.flagNumber ||
      regMember?.flagNumber ||
      deps.assignOrGetFlagNumber(resolvedLoginUsername, resolvedCountry);

    socket.emit('revealedNicksResult', {
      targetUsername: resolvedLoginUsername,
      originalUsername: resolvedOriginalUsername,
      displayName: resolvedDisplayName,
      avatarUrl: targetUser?.avatarUrl || regMember?.avatarUrl,
      flagNumber: resolvedFlagNumber,
      isRegisteredMember: Boolean(regMember && regMember.role !== 'guest'),
      firstRegisteredAccount: firstAccountCandidate
        ? {
            username: firstAccountCandidate.username,
            originalUsername: firstAccountCandidate.originalUsername,
            displayName: firstAccountCandidate.displayName,
            role: firstAccountCandidate.role,
            isGuest: firstAccountCandidate.isGuest,
            flag: firstAccountCandidate.flag,
            flagNumber: firstAccountCandidate.flagNumber
          }
        : undefined,
      accountDetails,
      ip: primaryIp,
      ipHistory: ipHistoryList,
      device: resolvedDevice,
      deviceFingerprint: resolvedFingerprint,
      country: resolvedCountry,
      accountsCount: accounts.length,
      accounts,
      accountMatchReasons,
      role: resolvedRole,
      room: resolvedRoom,
      flag: resolvedCountry,
      isOnline: isUserOnline,
      lastSeen: resolvedLastSeen,
      isIncognito: Boolean(targetUser?.isIncognito || regMember?.isIncognito)
    });

    deps.logMonitorEvent(
      'security',
      `كشف نكات العضو [${resolvedDisplayName}] (الأصل: ${resolvedOriginalUsername}) بواسطة ${admin.username} (IP: ${primaryIp}, عدد الآيبيهات: ${ipHistoryList.length}, عدد العضويات: ${accounts.length}, الحالة: ${isUserOnline ? 'متصل' : 'أوفلاين'})`,
      admin.username,
      resolvedLoginUsername
    );
  };

  socket.on('revealNicks', ({ targetUsername }: { targetUsername: string }) => {
    const admin = deps.findSocketUser(socket.id);
    executeRevealNicks(admin, targetUsername);
  });

  socket.on('getRoomStats', () => {
    socket.emit('roomStats', deps.getRoomStatistics());
  });

  socket.on('getBannedList', () => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isStaffUser(admin) && !deps.hasPermission(admin.role, 'canUnban'))) {
      return;
    }
    socket.emit('bannedListUpdated', Array.from(bannedRecords.values()));
  });

  socket.on('getMutedList', () => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isStaffUser(admin) && !deps.hasPermission(admin.role, 'canMute') && !deps.hasPermission(admin.role, 'canMuteVoice'))) {
      return;
    }
    socket.emit('mutedListUpdated', Array.from(mutedRecords.values()));
  });

  socket.on('getRoomSettings', ({ room }: { room: string }) => {
    socket.emit('roomSettingsUpdated', { room, settings: deps.getRoomSettings(room) });
  });

  socket.on('verifyRoomPassword', async ({ roomId, password }: { roomId: string; password?: string }, callback?: (res: { ok: boolean; valid?: boolean; error?: string }) => void) => {
    const actor = deps.findSocketUser(socket.id);
    const roomObj = deps.findRoomDefinition(roomId);
    if (!roomObj) {
      callback?.({ ok: false, valid: false, error: 'الغرفة غير موجودة.' });
      return;
    }
    if (!roomObj.isPasswordProtected || !roomObj.password) {
      callback?.({ ok: true, valid: true });
      return;
    }
    if (actor && (deps.isSupremeHassan(actor) || actor.role === 'admin' || deps.getRoleLevel(actor.role) >= deps.getRoleLevel('admin'))) {
      callback?.({ ok: true, valid: true });
      return;
    }
    const passRateKey = `roompw:${roomObj.id}:${clientIp}`;
    if (!(await deps.checkHttpRateLimitAsync('roompw-check', passRateKey, 8, 60_000))) {
      callback?.({ ok: false, valid: false, error: 'تم تجاوز عدد المحاولات المسموح بها، يرجى الانتظار دقيقة 🔒' });
      return;
    }
    if ((password || '').trim() === roomObj.password) {
      callback?.({ ok: true, valid: true });
    } else {
      callback?.({ ok: false, valid: false, error: 'كلمة المرور غير صحيحة، يرجى إعادة المحاولة' });
    }
  });

  socket.on('getServerSecurity', () => {
    const serverSecurity = deps.getServerSecurity();
    const actor = deps.findSocketUser(socket.id);
    if (deps.isStaffUser(actor)) {
      socket.emit('serverSecurityUpdated', serverSecurity);
    } else {
      socket.emit('serverSecurityUpdated', deps.getPublicServerSecurity(serverSecurity));
    }
  });

  socket.on('updateServerSecurity', (newSettings: Partial<ServerSecuritySettings>) => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && admin.role !== 'admin' && deps.getRoleLevel(admin.role) < deps.getRoleLevel('admin'))) {
      socket.emit('systemAlert', 'إعدادات أمان السيرفر محصورة بمدير النظام والرتب العليا فقط.');
      return;
    }
    const serverSecurity = deps.getServerSecurity();
    if (newSettings && typeof newSettings === 'object') {
      if (typeof newSettings.emergencyLockdown === 'boolean') serverSecurity.emergencyLockdown = newSettings.emergencyLockdown;
      if (typeof newSettings.guestsAllowed === 'boolean') serverSecurity.guestsAllowed = newSettings.guestsAllowed;
      if (typeof newSettings.blockExternalLinks === 'boolean') serverSecurity.blockExternalLinks = newSettings.blockExternalLinks;
      if (newSettings.floodControlRate !== undefined) {
        const rate = Math.floor(Number(newSettings.floodControlRate));
        if (Number.isFinite(rate)) serverSecurity.floodControlRate = Math.min(30, Math.max(1, rate));
      }
      if (typeof newSettings.marqueeTicker === 'string') {
        serverSecurity.marqueeTicker = deps.sanitizeText(newSettings.marqueeTicker).slice(0, 500);
      }
      if (typeof newSettings.autoIpBanEnabled === 'boolean') serverSecurity.autoIpBanEnabled = newSettings.autoIpBanEnabled;
      if (newSettings.autoIpBanThreshold !== undefined) {
        const thresh = Math.floor(Number(newSettings.autoIpBanThreshold));
        if (Number.isFinite(thresh)) serverSecurity.autoIpBanThreshold = Math.min(20, Math.max(1, thresh));
      }
      if (newSettings.autoIpBanWindowMinutes !== undefined) {
        const winMins = Math.floor(Number(newSettings.autoIpBanWindowMinutes));
        if (Number.isFinite(winMins)) serverSecurity.autoIpBanWindowMinutes = Math.min(1440, Math.max(1, winMins));
      }
      if (newSettings.autoIpBanDurationMinutes !== undefined) {
        const durMins = Math.floor(Number(newSettings.autoIpBanDurationMinutes));
        if (Number.isFinite(durMins)) serverSecurity.autoIpBanDurationMinutes = Math.min(525600, Math.max(0, durMins));
      }
      if (typeof newSettings.geoRestrictionEnabled === 'boolean') serverSecurity.geoRestrictionEnabled = newSettings.geoRestrictionEnabled;
      if (newSettings.geoRestrictionMode === 'blacklist' || newSettings.geoRestrictionMode === 'whitelist') {
        serverSecurity.geoRestrictionMode = newSettings.geoRestrictionMode;
      }
      if (Array.isArray(newSettings.geoRestrictedCountries)) {
        serverSecurity.geoRestrictedCountries = newSettings.geoRestrictedCountries
          .filter((c): c is string => typeof c === 'string')
          .map((c) => deps.sanitizeText(c).slice(0, 12))
          .filter(Boolean)
          .slice(0, 200);
      }
      if (typeof newSettings.geoBlockedCustomMessage === 'string') {
        serverSecurity.geoBlockedCustomMessage = deps.sanitizeText(newSettings.geoBlockedCustomMessage).slice(0, 400);
      }
      if (newSettings.offlineGraceSeconds !== undefined) {
        const v = Math.floor(Number(newSettings.offlineGraceSeconds));
        if (Number.isFinite(v)) serverSecurity.offlineGraceSeconds = Math.min(3600, Math.max(10, v));
      }
      if (newSettings.micGraceSeconds !== undefined) {
        const v = Math.floor(Number(newSettings.micGraceSeconds));
        if (Number.isFinite(v)) serverSecurity.micGraceSeconds = Math.min(1800, Math.max(10, v));
      }
      if (newSettings.awayDelaySeconds !== undefined) {
        const v = Math.floor(Number(newSettings.awayDelaySeconds));
        if (Number.isFinite(v)) serverSecurity.awayDelaySeconds = Math.min(3600, Math.max(5, v));
      }
      if (newSettings.reconnectBannerDelaySeconds !== undefined) {
        const v = Math.floor(Number(newSettings.reconnectBannerDelaySeconds));
        if (Number.isFinite(v)) serverSecurity.reconnectBannerDelaySeconds = Math.min(120, Math.max(1, v));
      }
      if (newSettings.likeCooldownSeconds !== undefined) {
        const v = Math.floor(Number(newSettings.likeCooldownSeconds));
        if (Number.isFinite(v)) serverSecurity.likeCooldownSeconds = Math.min(86400, Math.max(5, v));
      }
      if (
        newSettings.waitingRoomMode === 'off' ||
        newSettings.waitingRoomMode === 'guests_only' ||
        newSettings.waitingRoomMode === 'suspicious_only' ||
        newSettings.waitingRoomMode === 'all_new'
      ) {
        serverSecurity.waitingRoomMode = newSettings.waitingRoomMode;
      }
      if (typeof newSettings.waitingRoomWelcomeMessage === 'string') {
        serverSecurity.waitingRoomWelcomeMessage = deps.sanitizeText(newSettings.waitingRoomWelcomeMessage).slice(0, 500);
      }
      if (newSettings.waitingRoomAutoApproveSeconds !== undefined) {
        const v = Math.floor(Number(newSettings.waitingRoomAutoApproveSeconds));
        if (Number.isFinite(v)) serverSecurity.waitingRoomAutoApproveSeconds = Math.min(3600, Math.max(0, v));
      }
    }
    deps.saveServerSecurity();
    const publicSec = deps.getPublicServerSecurity(serverSecurity);
    for (const s of io.sockets.sockets.values()) {
      const sUser = deps.findSocketUser(s.id);
      if (deps.isStaffUser(sUser)) {
        s.emit('serverSecurityUpdated', serverSecurity);
      } else {
        s.emit('serverSecurityUpdated', publicSec);
      }
    }
    deps.logMonitorEvent('security', `تحديث إعدادات أمان الدردشة بواسطة مدير النظام [${admin.username}]`, admin.username);
    socket.emit('systemAlert', 'تم حفظ وتطبيق إعدادات أمان الدردشة بنجاح 🛡️');
  });

  socket.on('getWaitingRoomList', () => {
    const actor = deps.findSocketUser(socket.id);
    if (!actor || (!deps.isStaffUser(actor) && !deps.hasPermission(actor.role, 'canManageWaitingRoom'))) return;
    socket.emit('waitingRoomUpdated', deps.getWaitingRoomUsersPayload());
  });

  socket.on('approveWaitingRoomUser', ({ username, targetRoom }: { username: string; targetRoom?: string }) => {
    const actor = deps.findSocketUser(socket.id);
    const canManage = Boolean(actor && (deps.isSupremeHassan(actor) || deps.hasPermission(actor.role, 'canManageWaitingRoom')));
    if (!actor || !canManage) {
      socket.emit('systemAlert', 'عفواً، ليست لديك صلاحية قبول المنتظرين في غرفة الانتظار.');
      return;
    }
    const ok = deps.approveUserFromWaitingRoom(username, actor.username, targetRoom);
    if (ok) {
      socket.emit('systemAlert', `✅ تمت الموافقة على دخول [${username}] وإدخاله للدردشة.`);
    } else {
      socket.emit('systemAlert', 'لم يتم العثور على هذا المستخدم في غرفة الانتظار.');
    }
  });

  socket.on('approveAllWaitingRoom', () => {
    const actor = deps.findSocketUser(socket.id);
    const canManage = Boolean(actor && (deps.isSupremeHassan(actor) || deps.hasPermission(actor.role, 'canManageWaitingRoom')));
    if (!actor || !canManage) {
      socket.emit('systemAlert', 'عفواً، ليست لديك صلاحية قبول المنتظرين في غرفة الانتظار.');
      return;
    }
    const waitingNames = users.filter((u) => u.isInWaitingRoom).map((u) => u.username);
    let count = 0;
    for (const uname of waitingNames) {
      if (deps.approveUserFromWaitingRoom(uname, actor.username)) count++;
    }
    socket.emit('systemAlert', count > 0 ? `✅ تم قبول وإدخال (${count}) من المنتظرين دفعة واحدة.` : 'لا يوجد منتظرون حالياً.');
  });

  socket.on('rejectWaitingRoomUser', ({ username, ban, reason }: { username: string; ban?: boolean; reason?: string }) => {
    const actor = deps.findSocketUser(socket.id);
    const canManage = Boolean(actor && (deps.isSupremeHassan(actor) || deps.hasPermission(actor.role, 'canManageWaitingRoom')));
    if (!actor || !canManage) {
      socket.emit('systemAlert', 'عفواً، ليست لديك صلاحية رفض المنتظرين.');
      return;
    }
    const cleanName = deps.sanitizeText(username || '').trim();
    const target = users.find((u) => u.username.toLowerCase() === cleanName.toLowerCase() && u.isInWaitingRoom);
    if (!target) {
      socket.emit('systemAlert', 'المستخدم غير موجود في غرفة الانتظار.');
      return;
    }
    const perm = deps.canPerformModeration(actor, target, ban ? 'ban' : 'kick');
    if (!perm.allowed) {
      socket.emit('systemAlert', perm.reason || 'صلاحية غير كافية.');
      return;
    }

    deps.clearWaitingRoomTimer(target.username);
    const cleanReason = deps.sanitizeText(reason || '').trim() || 'تم رفض طلب الدخول من غرفة الانتظار';

    if (ban) {
      const banIdentity = deps.collectBanTargetIdentity(target.username);
      const nowBanTs = Date.now();
      const ipExpiresAt = banIdentity.targetIpsList.length > 0 ? nowBanTs + 24 * 60 * 60 * 1000 : undefined;
      banIdentity.targetIpsList.forEach((bIp) => bannedIps.add(bIp));
      bannedUsers.add(target.username.toLowerCase());
      banIdentity.targetFingerprintsList.forEach((fpItem) => deps.addFingerprintToBanSet(fpItem));
      banIdentity.associatedAccounts.forEach((acc) => bannedUsers.add(acc.toLowerCase()));
      bannedRecords.set(target.username.toLowerCase(), {
        username: target.username,
        ip: banIdentity.targetIp,
        ips: banIdentity.targetIpsList,
        deviceFingerprint: banIdentity.targetFingerprint,
        deviceFingerprints: banIdentity.targetFingerprintsList,
        reason: cleanReason,
        bannedBy: actor.username,
        timestamp: nowBanTs,
        ...(ipExpiresAt ? { ipExpiresAt } : {})
      });
      deps.saveBans();
      deps.emitToAuthorizedStaff('bannedListUpdated', Array.from(bannedRecords.values()), 'canUnban');
    } else {
      const cooldownUntil = Date.now() + 2 * 60 * 1000;
      kickedCooldownMap.set(target.username.toLowerCase(), cooldownUntil);
      if (deps.isBannableIp(target.ipAddress)) kickedCooldownMap.set(target.ipAddress!, cooldownUntil);
      deps.syncModerationCluster();
    }

    for (const [sTok, sObj] of activeSessions.entries()) {
      if (sObj.user?.username?.toLowerCase() === target.username.toLowerCase()) {
        activeSessions.delete(sTok);
      }
    }
    usernameToSessionMap.delete(target.username.toLowerCase());
    deps.revokeUserSessionTokens({ username: target.username, bumpVersion: true });
    deps.persistActiveSessions();

    deps.endActivePrivateCallForUser(target.id, target.username, 'تم رفض طلب الدخول');
    deps.cleanupUserLiveState(target.id, undefined, target.username);
    io.to(target.id).emit('kickedByAdmin', {
      reason: ban ? `🚫 تم حظر دخولك بقرار إداري (${cleanReason}).` : `⚠️ تم رفض طلب دخولك من غرفة الانتظار (${cleanReason}).`,
      by: actor.username
    });
    const tSock = io.sockets.sockets.get(target.id);
    if (tSock) {
      try {
        tSock.leave(WAITING_ROOM_ID);
        tSock.disconnect(true);
      } catch {}
    }
    const idx = users.findIndex((u) => u.id === target.id);
    if (idx !== -1) users.splice(idx, 1);

    deps.broadcastWaitingRoomToStaff();
    deps.emitPresenceDelta('leave', target);
    deps.logMonitorEvent('security', `${ban ? 'حظر' : 'رفض وطرد'} [${target.username}] من غرفة الانتظار بواسطة [${actor.username}] (${cleanReason})`, actor.username, target.username);
    socket.emit('systemAlert', `🚫 تم ${ban ? 'حظر' : 'رفض وإبعاد'} [${target.username}] من غرفة الانتظار.`);
  });

  socket.on('getChatQualitySettings', () => {
    socket.emit('chatQualityUpdated', deps.getChatQualitySettings());
  });

  socket.on('updateChatQualitySettings', async (newSettings: Partial<ChatQualitySettings>, callback?: (res: { ok: boolean; error?: string; settings?: ChatQualitySettings }) => void) => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !(deps.hasPermission(admin.role, 'canAccessControlPanel') && deps.getRoleLevel(admin.role) >= deps.getRoleLevel('admin')))) {
      socket.emit('systemAlert', 'تعديل إعدادات جودة الشات والتكيّف محصور بمدير النظام والرتب العليا فقط.');
      if (typeof callback === 'function') {
        callback({ ok: false, error: 'صلاحية غير كافية لتعديل إعدادات الجودة.' });
      }
      return;
    }

    const base = deps.getChatQualitySettings();
    const nextQuality = clampChatQualitySettings(
      {
        ...(newSettings && typeof newSettings === 'object' ? newSettings : {}),
        updatedAt: Date.now(),
        updatedBy: admin.username
      },
      base
    );
    deps.setChatQualitySettings(nextQuality);
    dataManager.setBatchWriteIntervalMs(nextQuality.dbBatchWriteMs);
    await deps.saveChatQualitySettings();
    io.emit('chatQualityUpdated', nextQuality);
    deps.logMonitorEvent('security', `تحديث إعدادات الجودة والتكيّف (${nextQuality.preset}) بواسطة [${admin.username}]`, admin.username);
    socket.emit('systemAlert', 'تم حفظ وتطبيق إعدادات الجودة والتكيّف مع الشبكة بنجاح ⚡');
    if (typeof callback === 'function') {
      callback({ ok: true, settings: nextQuality });
    }
  });

  socket.on('getLikesSettings', () => {
    socket.emit('likesSettingsUpdated', deps.getLikesSettings());
  });

  socket.on('updateLikesSettings', (newSettings: Partial<LikesThresholdSettings>) => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !(deps.hasPermission(admin.role, 'canAccessControlPanel') && deps.getRoleLevel(admin.role) >= deps.getRoleLevel('admin')))) {
      socket.emit('systemAlert', 'تعديل شروط اللايكات محصور بطاقم الإدارة.');
      return;
    }
    const prev = deps.getLikesSettings();
    const nextLikes: LikesThresholdSettings = {
      roomTextLikes: Math.max(0, parseInt(String(newSettings.roomTextLikes ?? prev.roomTextLikes), 10) || 0),
      roomMediaLikes: Math.max(0, parseInt(String(newSettings.roomMediaLikes ?? prev.roomMediaLikes), 10) || 0),
      wallTextLikes: Math.max(0, parseInt(String(newSettings.wallTextLikes ?? prev.wallTextLikes), 10) || 0),
      wallMediaLikes: Math.max(0, parseInt(String(newSettings.wallMediaLikes ?? prev.wallMediaLikes), 10) || 0),
      pmTextLikes: Math.max(0, parseInt(String(newSettings.pmTextLikes ?? prev.pmTextLikes), 10) || 0),
      pmMediaLikes: Math.max(0, parseInt(String(newSettings.pmMediaLikes ?? prev.pmMediaLikes), 10) || 0),
      micLikes: Math.max(0, parseInt(String(newSettings.micLikes ?? prev.micLikes), 10) || 0),
      callLikes: Math.max(0, parseInt(String(newSettings.callLikes ?? prev.callLikes), 10) || 0)
    };
    deps.setLikesSettings(nextLikes);
    deps.saveLikesSettings();
    io.emit('likesSettingsUpdated', nextLikes);
    deps.logMonitorEvent('security', `تحديث شروط اللايكات المطلوبة للرسائل والوسائط والمايك بواسطة [${admin.username}]`, admin.username);
    socket.emit('systemAlert', 'تم حفظ وتطبيق شروط اللايكات بنجاح 👍💾');
  });

  socket.on('updateRoomDetails', async (data: {
    roomId: string;
    name?: string;
    desc?: string;
    bannerUrl?: string;
    voiceLimit?: number;
    micMaxDurationSeconds?: number;
    maxMembers?: number;
    isPasswordProtected?: boolean;
    password?: string;
    isChatLocked?: boolean;
    slowModeSeconds?: number;
    isVoiceLocked?: boolean;
    showDeletedNotice?: boolean;
    pinnedTopic?: string;
    welcomeMessage?: string;
    welcomeEnabled?: boolean;
    wallpaper?: string;
  }) => {
    const admin = deps.findSocketUser(socket.id);
    const hasBannerPerm = Boolean(admin && (
      deps.isSupremeHassan(admin) ||
      deps.hasPermission(admin.role, 'canEditRoomBanner') ||
      deps.hasPermission(admin.role, 'canChangeRoomSettings')
    ));
    const canLockChatPerm = Boolean(admin && (deps.isSupremeHassan(admin) || deps.hasPermission(admin.role, 'canChangeRoomSettings') || deps.hasPermission(admin.role, 'canLockRoom')));
    const canSlowModePerm = Boolean(admin && (deps.isSupremeHassan(admin) || deps.hasPermission(admin.role, 'canChangeRoomSettings') || deps.hasPermission(admin.role, 'canSetSlowMode')));
    const canLockVoicePerm = Boolean(admin && (deps.isSupremeHassan(admin) || deps.hasPermission(admin.role, 'canChangeRoomSettings') || deps.hasPermission(admin.role, 'canLockVoice')));
    const isAuthorized = Boolean(admin && (
      deps.isSupremeHassan(admin) ||
      deps.hasPermission(admin.role, 'canChangeRoomSettings')
    ));
    const hasAnyGranularRoomPerm = Boolean(isAuthorized || canLockChatPerm || canSlowModePerm || canLockVoicePerm);

    if (!hasAnyGranularRoomPerm && !(data.bannerUrl !== undefined && hasBannerPerm)) {
      socket.emit('systemAlert', 'ليس لديك صلاحية تعديل إعدادات الغرفة أو بنرها 🔒');
      deps.logMonitorEvent('security', `محاولة غير مصرح بها لتعديل إعدادات الغرفة [${data.roomId}] بواسطة [${admin?.username || 'مجهول'}] (الرتبة: ${admin?.role || 'غير معروف'})`, admin?.username || 'مجهول');
      return;
    }

    const room = deps.findRoomDefinition(data.roomId);
    const canonicalRoomId = room ? room.id : deps.sanitizeText(data.roomId);
    if (!canonicalRoomId) return;

    if (room) {
      if (isAuthorized) {
        if (data.name !== undefined) {
          const cleanName = deps.sanitizeText(data.name).slice(0, 60);
          if (cleanName) room.name = cleanName;
        }
        if (data.desc !== undefined) room.desc = deps.sanitizeText(data.desc).slice(0, 200);
        if (data.voiceLimit !== undefined) {
          const nextLimit = Number(data.voiceLimit);
          if (Number.isFinite(nextLimit) && nextLimit >= 1) {
            room.voiceLimit = Math.max(1, Math.min(5, Math.round(nextLimit)));
          }
        }
        if (data.micMaxDurationSeconds !== undefined) {
          const parsedDur = Number(data.micMaxDurationSeconds || 0);
          if (Number.isFinite(parsedDur) && parsedDur >= 15) {
            room.micMaxDurationSeconds = Math.min(3600, Math.round(parsedDur));
          } else {
            delete room.micMaxDurationSeconds;
          }
        }
        if (data.maxMembers !== undefined) {
          const parsedCap = Number(data.maxMembers || 0);
          if (Number.isFinite(parsedCap) && parsedCap >= 1) {
            room.maxMembers = Math.min(5000, Math.round(parsedCap));
          } else {
            delete room.maxMembers;
          }
        }
        if (data.isPasswordProtected === false) {
          room.isPasswordProtected = false;
          delete room.password;
        } else if (data.isPasswordProtected === true || (data.password && data.password.trim())) {
          if (data.password && data.password.trim()) {
            room.isPasswordProtected = true;
            room.password = deps.sanitizeText(data.password.trim()).slice(0, 64);
          }
        }
      }
      if (data.bannerUrl !== undefined) {
        if (!hasBannerPerm) {
          socket.emit('systemAlert', 'ليس لديك صلاحية تغيير بنر الغرفة 🔒');
        } else {
          const cleanBanner = String(data.bannerUrl || '').trim();
          if (!cleanBanner) {
            delete room.bannerUrl;
          } else {
            const safeBanner = await deps.ensureMediaUrlNotBase64(cleanBanner, { allowLocalFallback: true, folder: 'banners' });
            if (!safeBanner) {
              socket.emit('systemAlert', 'رابط بنر الغرفة غير صالح أو غير آمن.');
            } else {
              room.bannerUrl = safeBanner;
            }
          }
        }
      }
      deps.saveChatRooms();
      deps.broadcastRoomsUpdate();
    }
    if (hasAnyGranularRoomPerm) {
      const curSettings = deps.getRoomSettings(canonicalRoomId);
      if (data.isChatLocked !== undefined && canLockChatPerm) curSettings.isChatLocked = Boolean(data.isChatLocked);
      if (data.slowModeSeconds !== undefined && canSlowModePerm) {
        const sm = Number(data.slowModeSeconds);
        if (Number.isFinite(sm)) {
          curSettings.slowModeSeconds = Math.max(0, Math.min(3600, Math.round(sm)));
        }
      }
      if (data.isVoiceLocked !== undefined && canLockVoicePerm) curSettings.isVoiceLocked = Boolean(data.isVoiceLocked);
      if (data.showDeletedNotice !== undefined && isAuthorized) {
        curSettings.showDeletedNotice = Boolean(data.showDeletedNotice);
      }
      if (data.pinnedTopic !== undefined && isAuthorized) {
        curSettings.pinnedTopic = deps.sanitizeText(data.pinnedTopic).slice(0, 300);
        io.to(canonicalRoomId).emit('pinnedTopic', curSettings.pinnedTopic);
      }
      if (data.welcomeMessage !== undefined && isAuthorized) curSettings.welcomeMessage = deps.sanitizeText(data.welcomeMessage).slice(0, 500);
      if (data.welcomeEnabled !== undefined && isAuthorized) curSettings.welcomeEnabled = Boolean(data.welcomeEnabled);
      if (data.wallpaper !== undefined && isAuthorized) {
        const rawWall = String(data.wallpaper || '').trim();
        if (!rawWall) {
          curSettings.wallpaper = '';
        } else {
          const safeWall = (rawWall.startsWith('http') || rawWall.startsWith('/') || rawWall.startsWith('data:'))
            ? deps.sanitizeUrl(rawWall)
            : deps.sanitizeCssValue(rawWall);
          if (safeWall !== undefined && safeWall !== '') {
            curSettings.wallpaper = safeWall;
          }
        }
      }
      deps.saveRoomSettings();
      io.to(canonicalRoomId).emit('roomSettingsUpdated', { room: canonicalRoomId, settings: curSettings });
      if (!socket.rooms.has(canonicalRoomId)) {
        socket.emit('roomSettingsUpdated', { room: canonicalRoomId, settings: curSettings });
      }
    }
    deps.logMonitorEvent('room', `عدل المشرف [${admin!.username}] إعدادات غرفة [${canonicalRoomId}]`, admin!.username);
    socket.emit('systemAlert', `تم حفظ وتحديث إعدادات غرفة [${canonicalRoomId}] بنجاح ⚙️`);
  });

  socket.on('getStaffMemos', () => {
    const admin = deps.findSocketUser(socket.id);
    if (!deps.isStaffUser(admin)) return;
    socket.emit('staffMemosUpdated', deps.getStaffMemos());
  });

  socket.on('addStaffMemo', ({ text, priority }: { text: string; priority?: 'low' | 'normal' | 'urgent' }) => {
    const user = deps.findSocketUser(socket.id);
    if (!user || !deps.isStaffUser(user)) {
      socket.emit('systemAlert', 'كتابة الملاحظات الإدارية محصورة بطاقم الإدارة.');
      return;
    }
    const clean = deps.sanitizeText(text);
    if (!clean) return;
    const newMemo: StaffMemo = {
      id: `memo-${Date.now()}`,
      author: user.username,
      role: user.role,
      text: clean,
      priority: priority || 'normal',
      timestamp: Date.now(),
      timeFormatted: new Date().toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' })
    };
    const nextMemos = [newMemo, ...deps.getStaffMemos()];
    if (nextMemos.length > 50) nextMemos.pop();
    deps.setStaffMemos(nextMemos);
    deps.saveStaffMemos();
    deps.emitToAuthorizedStaff('staffMemosUpdated', nextMemos);
    socket.emit('systemAlert', 'تمت إضافة الملاحظة الإدارية بنجاح 📝');
  });

  socket.on('deleteStaffMemo', ({ memoId }: { memoId: string }) => {
    const user = deps.findSocketUser(socket.id);
    if (!deps.isStaffUser(user)) return;
    const nextMemos = deps.getStaffMemos().filter((m) => m.id !== memoId);
    deps.setStaffMemos(nextMemos);
    deps.saveStaffMemos();
    deps.emitToAuthorizedStaff('staffMemosUpdated', nextMemos);
  });

  socket.on('manualBan', ({ username, ip, reason }: { username: string; ip?: string; reason?: string }) => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canBan'))) {
      socket.emit('systemAlert', 'صلاحية الحظر والباند محصورة بمدير النظام وطاقم الإدارة المصرح لهم.');
      return;
    }
    const cleanName = deps.sanitizeText(username?.trim());
    if (!cleanName) return;

    const targetMember = deps.getRegisteredMember(cleanName)?.member;
    const targetLive = users.find((u) => u.username.toLowerCase() === cleanName.toLowerCase());
    const targetRole = targetLive?.role || targetMember?.role || 'member';
    if (!deps.isSupremeHassan(admin) && deps.getRoleLevel(targetRole) >= deps.getRoleLevel(admin.role)) {
      socket.emit('systemAlert', 'لا يمكنك حظر عضو ذو رتبة مساوية أو أعلى من رتبتك.');
      return;
    }

    const banIdentity = deps.collectBanTargetIdentity(cleanName, ip?.trim());
    const targetIp = banIdentity.targetIp || ip?.trim() || '';
    const targetFingerprintsList = banIdentity.targetFingerprintsList;
    const targetFingerprint = banIdentity.targetFingerprint;
    const targetCore = getHardwareCore(targetFingerprint);

    bannedUsers.add(cleanName.toLowerCase());
    banIdentity.targetIpsList.forEach((bIp) => bannedIps.add(bIp));
    targetFingerprintsList.forEach((fpItem) => deps.addFingerprintToBanSet(fpItem));
    banIdentity.associatedAccounts.forEach((acc) => bannedUsers.add(acc.toLowerCase()));

    bannedRecords.set(cleanName.toLowerCase(), {
      username: cleanName,
      ip: targetIp || undefined,
      ips: banIdentity.targetIpsList,
      deviceFingerprint: targetFingerprint,
      deviceFingerprints: targetFingerprintsList,
      reason: reason?.trim() || 'حظر إداري يدوي مباشر',
      bannedBy: admin.username,
      timestamp: Date.now()
    });
    deps.saveBans();

    const affectedBanUsers = new Set<string>();
    for (const [sTok, sObj] of activeSessions.entries()) {
      if (deps.isSupremeHassan(sObj.user) || deps.isUsernameSupremeHassan(sObj.user?.username)) continue;
      const sFp = sObj.user?.deviceFingerprint;
      if (
        sObj.user?.username?.toLowerCase() === cleanName.toLowerCase() ||
        (sObj.user?.ipAddress && banIdentity.targetIpsList.includes(sObj.user.ipAddress)) ||
        (targetFingerprint && sFp && (sFp === targetFingerprint || (targetCore && getHardwareCore(sFp) === targetCore)))
      ) {
        if (sObj.user?.username) affectedBanUsers.add(sObj.user.username);
        activeSessions.delete(sTok);
        deps.revokeUserSessionTokens({ sessionToken: sTok, bumpVersion: false });
      }
    }
    if (!deps.isUsernameSupremeHassan(cleanName)) {
      usernameToSessionMap.delete(cleanName.toLowerCase());
      deps.revokeUserSessionTokens({ username: cleanName, bumpVersion: true });
    }
    affectedBanUsers.forEach((uname) => {
      if (!deps.isUsernameSupremeHassan(uname)) {
        usernameToSessionMap.delete(uname.toLowerCase());
        deps.revokeUserSessionTokens({ username: uname, bumpVersion: true });
      }
    });
    deps.persistActiveSessions();

    const liveMatches = users.filter(
      (u) =>
        !deps.isSupremeHassan(u) &&
        !deps.isUsernameSupremeHassan(u.username) &&
        (u.username.toLowerCase() === cleanName.toLowerCase() ||
          (u.ipAddress && banIdentity.targetIpsList.includes(u.ipAddress)) ||
          (targetFingerprint && u.deviceFingerprint && (u.deviceFingerprint === targetFingerprint || (targetCore && getHardwareCore(u.deviceFingerprint) === targetCore))))
    );
    liveMatches.forEach((target) => {
      deps.endActivePrivateCallForUser(target.id, target.username, 'تم حظرك نهائياً بقرار إداري.');
      deps.cleanupUserLiveState(target.id, undefined, target.username);
      if (target.micSlot !== null || target.isVoice) {
        deps.releaseUserMic(target, target.room);
      }
      io.to(target.id).emit('kickedByAdmin', { reason: 'تم حظرك نهائياً من دخول حسان برو بقرار إداري.', by: admin.username });
      const tIdx = users.findIndex((u) => u.id === target.id);
      if (tIdx !== -1) users.splice(tIdx, 1);
      const targetSock = io.sockets.sockets.get(target.id) as (typeof socket & { __explicitTermination?: boolean }) | undefined;
      if (targetSock) {
        targetSock.__explicitTermination = true;
        try {
          targetSock.leave(target.room);
          targetSock.disconnect(true);
        } catch {}
      }
      deps.emitRoomPresenceDelta(target.room, 'leave', target);
      deps.emitPresenceDelta('leave', target);
    });
    if (liveMatches.length > 0) {
      deps.broadcastRoomsUpdate();
    }
    deps.broadcastAllRegisteredMembers();
    deps.emitToAuthorizedStaff('bannedListUpdated', Array.from(bannedRecords.values()), 'canUnban');
    deps.logMonitorEvent('ban', `حظر يدوي مباشر لـ [${cleanName}] بواسطة ${admin.username}`, admin.username, cleanName);
    socket.emit('systemAlert', `تم تطبيق الحظر اليدوي على [${cleanName}] وبصمة جهازه بنجاح.`);
  });

  const executeGlobalBroadcast = (admin: ConnectedUser, title: string | undefined, text: string) => {
    if (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canBroadcast')) {
      socket.emit('systemAlert', 'عفواً، إرسال الإشعار العام العاجل متاح للإدارة والمشرفين المصرح لهم فقط.');
      return;
    }
    const cleanText = deps.sanitizeText(text);
    if (!cleanText) return;
    const cleanTitle = typeof title === 'string' && title.trim() ? deps.sanitizeText(title) : 'إعلان ملكي عاجل من إدارة حسان برو 🦅';

    io.emit('criticalGlobalBroadcast', {
      id: `broadcast-${Date.now()}`,
      title: cleanTitle,
      text: cleanText,
      sender: admin.username,
      senderRole: admin.role,
      time: new Date().toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' })
    });
    deps.logMonitorEvent('warn', `إرسال بث أحمر عاجل لجميع الغرف بواسطة [${admin.role.toUpperCase()}] ${admin.username}: "${cleanText}"`, admin.username);
  };

  socket.on('globalBroadcast', ({ title, text }: { title?: string; text: string }) => {
    const admin = users.find((u) => u.id === socket.id);
    if (!admin) {
      socket.emit('systemAlert', 'عفواً، إرسال الإشعار العام العاجل متاح للإدارة والمشرفين المصرح لهم فقط.');
      return;
    }
    executeGlobalBroadcast(admin, title, text);
  });

  socket.on('getActiveSessions', () => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || !deps.isStaffUser(admin)) {
      socket.emit('systemAlert', 'عرض الجلسات النشطة محصور بطاقم الإدارة.');
      return;
    }
    const sessionList = Array.from(activeSessions.values())
      .filter((s) => !s.isExplicitlyLoggedOut && s.user?.username)
      .map((s) => ({
        sessionId: deps.getOpaqueSessionId(s.sessionToken),
        username: s.user.username,
        role: s.user.role,
        room: s.user.room,
        ip: s.user.ipAddress || s.user.ip || 'غير مسجل',
        device: s.user.deviceInfo || 'جهاز غير معروف',
        flag: s.user.flag || '🇾🇪',
        lastActive: s.lastActiveTime,
        currentSocketId: s.currentSocketId,
        isOnline: users.some(
          (u) =>
            u.id === s.currentSocketId &&
            u.presenceState !== 'offline' &&
            Boolean(io.sockets.sockets.get(u.id)?.connected)
        )
      }));
    socket.emit('activeSessionsList', sessionList);
  });

  socket.on('terminateSession', ({ sessionId, sessionToken }: { sessionId?: string; sessionToken?: string }) => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || !deps.isStaffUser(admin)) {
      socket.emit('systemAlert', 'إنهاء الجلسات محصور بطاقم الإدارة.');
      return;
    }
    let resolvedToken = '';
    let sess: UserSession | undefined;
    if (typeof sessionId === 'string' && sessionId.trim()) {
      const targetSid = sessionId.trim();
      for (const [tok, s] of activeSessions.entries()) {
        if (deps.getOpaqueSessionId(tok) === targetSid) {
          resolvedToken = tok;
          sess = s;
          break;
        }
      }
    } else if (typeof sessionToken === 'string' && sessionToken.trim()) {
      const rawTok = sessionToken.trim();
      sess = activeSessions.get(rawTok);
      if (sess) resolvedToken = rawTok;
    }
    if (sess && resolvedToken) {
      const targetUser = sess.user;
      const targetRole = targetUser?.role || 'member';
      if (!deps.isSupremeHassan(admin) && deps.getRoleLevel(targetRole) >= deps.getRoleLevel(admin.role)) {
        socket.emit('systemAlert', 'لا يمكنك إنهاء جلسة لمستخدم ذو رتبة مساوية أو أعلى منك.');
        return;
      }
      deps.forceDisconnectUserSessions({
        sessionToken: resolvedToken,
        username: targetUser?.username,
        event: 'kickedByAdmin',
        reason: 'تم إنهاء جلستك من قبل الإدارة.',
        by: admin.username,
        bumpVersion: true
      });
      deps.logMonitorEvent('security', `إنهاء وإسقاط جلسة [${targetUser?.username}] بواسطة [${admin.role.toUpperCase()}] ${admin.username}`, admin.username, targetUser?.username);
      socket.emit('systemAlert', `تم إنهاء وإسقاط جلسة [${targetUser?.username}] بنجاح.`);
    }
  });

  socket.on('createRoom', async ({ name, desc, password, bannerUrl, voiceLimit, micMaxDurationSeconds, maxMembers }: { name: string; desc?: string; password?: string; bannerUrl?: string; voiceLimit?: number; micMaxDurationSeconds?: number; maxMembers?: number }) => {
    const admin = deps.findSocketUser(socket.id);
    const canCreateRoom = Boolean(
      admin && (
        deps.isSupremeHassan(admin) ||
        admin.role === 'admin' ||
        admin.role === 'super' ||
        deps.hasPermission(admin.role, 'canChangeRoomSettings') ||
        deps.hasPermission(admin.role, 'canManageRooms') ||
        deps.hasPermission(admin.role, 'canCreateRooms') ||
        deps.getRoleLevel(admin.role) >= 75
      )
    );
    if (!canCreateRoom) {
      socket.emit('systemAlert', 'ليس لديك صلاحية إنشاء غرفة جديدة 🔒');
      return;
    }

    const cleanName = deps.sanitizeText(name);
    if (!cleanName) return;
    if (chatRooms.some((r) => r.id.toLowerCase() === cleanName.toLowerCase() || r.name.toLowerCase() === cleanName.toLowerCase())) {
      socket.emit('systemAlert', `توجد غرفة بنفس الاسم [${cleanName}] بالفعل.`);
      return;
    }

    let safeBannerUrl: string | undefined;
    if (bannerUrl && String(bannerUrl).trim()) {
      const hasBannerPerm =
        deps.isSupremeHassan(admin) ||
        admin!.role === 'admin' ||
        deps.getRoleLevel(admin!.role) >= deps.getRoleLevel('admin') ||
        deps.hasPermission(admin!.role, 'canEditRoomBanner') ||
        deps.hasPermission(admin!.role, 'canChangeRoomSettings');
      if (!hasBannerPerm) {
        socket.emit('systemAlert', 'ليس لديك صلاحية تعيين بنر للغرفة 🔒');
      } else {
        safeBannerUrl = await deps.ensureMediaUrlNotBase64(String(bannerUrl).trim(), { allowLocalFallback: true, folder: 'banners' });
      }
    }

    const clampedVoiceLimit = Math.max(1, Math.min(5, Math.round(Number(voiceLimit) || 5)));
    const parsedMicDuration = Number(micMaxDurationSeconds || 0);
    const safeMicDuration = Number.isFinite(parsedMicDuration) && parsedMicDuration >= 15
      ? Math.min(3600, Math.round(parsedMicDuration))
      : 0;
    const parsedMaxMembers = Number(maxMembers || 0);
    const safeMaxMembers = Number.isFinite(parsedMaxMembers) && parsedMaxMembers >= 1
      ? Math.min(5000, Math.round(parsedMaxMembers))
      : 0;
    const newRoom: ChatRoom = {
      id: cleanName,
      name: `Room | ${cleanName}`,
      desc: deps.sanitizeText(desc) || 'غرفة جديدة في حسان برو',
      isPasswordProtected: !!password,
      password: password ? deps.sanitizeText(password) : undefined,
      bannerUrl: safeBannerUrl || undefined,
      voiceLimit: clampedVoiceLimit,
      activeVoiceCount: 0,
      ...(safeMicDuration > 0 ? { micMaxDurationSeconds: safeMicDuration } : {}),
      ...(safeMaxMembers > 0 ? { maxMembers: safeMaxMembers } : {})
    };

    chatRooms.push(newRoom);
    deps.saveChatRooms();
    deps.broadcastRoomsUpdate();
    deps.logMonitorEvent('room', `أنشأ [${admin!.username}] غرفة جديدة [${cleanName}]`, admin!.username);
    socket.emit('systemAlert', `تم إنشاء غرفة [${cleanName}] بنجاح!`);
  });

  socket.on('getMonitorLogs', (payload?: { limit?: number }) => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canViewAuditLogs'))) {
      return;
    }
    const rawLimit = typeof payload?.limit === 'number' && payload.limit > 0 ? payload.limit : 200;
    const clampedLimit = Math.min(1000, Math.max(20, rawLimit));
    socket.emit('monitorLogs', deps.getMonitorLogs().slice(0, clampedLimit));
  });

  socket.on('getFilterAlerts', () => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canFilter') && !deps.hasPermission(admin.role, 'canManageFilterWords'))) return;
    socket.emit('filterAlertsList', filterAlerts);
  });

  socket.on('clearFilterAlerts', () => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canManageFilterWords') && !deps.hasPermission(admin.role, 'canFilter'))) {
      socket.emit('systemAlert', 'عفواً، صلاحية مسح سجل الفلتر محصورة بالإدارة والرتب المصرح لها.');
      return;
    }
    filterAlerts.length = 0;
    deps.emitToAuthorizedStaff('filterAlertsList', [], 'canFilter');
    socket.emit('systemAlert', 'تم تفريغ ومسح سجل تنبيهات الفلتر بنجاح 🧹');
  });

  socket.on('getMonitoredWords', () => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canManageFilterWords') && !deps.hasPermission(admin.role, 'canFilter'))) {
      return;
    }
    socket.emit('monitoredWordsUpdated', deps.getMonitoredWords());
  });

  socket.on('addMonitoredWord', ({ word }: { word: string }) => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canManageFilterWords'))) {
      socket.emit('systemAlert', 'عفواً، التحكم بكلمات الفلتر متاح فقط للرتب المصرح لها في جدول الصلاحيات.');
      return;
    }
    const cleanWord = deps.sanitizeText(word?.trim());
    const currentWords = deps.getMonitoredWords();
    if (cleanWord && !currentWords.includes(cleanWord)) {
      currentWords.push(cleanWord);
      deps.saveMonitoredWords();
      deps.emitToAuthorizedStaff('monitoredWordsUpdated', currentWords, 'canManageFilterWords');
      deps.logMonitorEvent('role', `أضاف [${admin.username}] الكلمة [${cleanWord}] إلى فلتر المراقبة`, admin.username);
      socket.emit('systemAlert', `تمت إضافة الكلمة [${cleanWord}] إلى فلتر المراقبة.`);
    }
  });

  socket.on('removeMonitoredWord', ({ word }: { word: string }) => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canManageFilterWords'))) {
      socket.emit('systemAlert', 'عفواً، التحكم بكلمات الفلتر متاح فقط للرتب المصرح لها في جدول الصلاحيات.');
      return;
    }
    const nextWords = deps.getMonitoredWords().filter((w) => w !== word);
    deps.setMonitoredWords(nextWords);
    deps.saveMonitoredWords();
    deps.emitToAuthorizedStaff('monitoredWordsUpdated', nextWords, 'canManageFilterWords');
    deps.logMonitorEvent('role', `حذف [${admin.username}] الكلمة [${word}] من فلتر المراقبة`, admin.username);
    socket.emit('systemAlert', `تم حذف الكلمة [${word}] من فلتر المراقبة.`);
  });

  socket.on('clearMonitorLogs', () => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (!deps.isSupremeHassan(admin) && !deps.hasPermission(admin.role, 'canClearAuditLogs'))) {
      socket.emit('systemAlert', 'عفواً، صلاحية حذف وإفراغ سجل المراقبة محصورة بالرتب المصرح لها في جدول الصلاحيات.');
      return;
    }
    deps.setMonitorLogs([]);
    deps.logMonitorEvent('role', `قام ${admin.username} بحذف وإفراغ سجل المراقبة كاملاً بطلب يدوي صريح`, admin.username);
    deps.saveAuditLogs(true);
    deps.emitToAuthorizedStaff('monitorLogs', deps.getMonitorLogs(), 'canViewAuditLogs');
    socket.emit('systemAlert', 'تم حذف وإفراغ السجل الإداري كاملاً من قاعدة البيانات بنجاح 🗑️');
  });

  socket.on('updateMessageRetentionLimits', (limits: Partial<MessageRetentionLimits>) => {
    const admin = deps.findSocketUser(socket.id);
    if (!admin || (admin.role !== 'hassan' && admin.role !== 'admin' && admin.role !== 'super' && deps.getRoleLevel(admin.role) < 75)) {
      socket.emit('systemAlert', 'تعديل سقف وحدود الرسائل محصور بطاقم الإدارة.');
      return;
    }
    if (limits && typeof limits === 'object') {
      if (typeof limits.roomMaxMessages === 'number' && limits.roomMaxMessages > 0) {
        messageRetentionLimits.roomMaxMessages = Math.max(1, Math.floor(limits.roomMaxMessages));
      }
      if (typeof limits.wallMaxPosts === 'number' && limits.wallMaxPosts > 0) {
        messageRetentionLimits.wallMaxPosts = Math.max(1, Math.floor(limits.wallMaxPosts));
      }
      if (typeof limits.privateMaxMessages === 'number' && limits.privateMaxMessages > 0) {
        messageRetentionLimits.privateMaxMessages = Math.max(1, Math.floor(limits.privateMaxMessages));
      }
      const prevEphRooms = messageRetentionLimits.ephemeralRoomsMode !== false;
      const prevEphPm = messageRetentionLimits.ephemeralPrivateMode !== false;
      if (typeof limits.ephemeralRoomsMode === 'boolean') {
        messageRetentionLimits.ephemeralRoomsMode = limits.ephemeralRoomsMode;
      }
      if (typeof limits.ephemeralPrivateMode === 'boolean') {
        messageRetentionLimits.ephemeralPrivateMode = limits.ephemeralPrivateMode;
      }
      deps.saveMessageRetentionLimits();
      if (messageRetentionLimits.ephemeralRoomsMode !== false) {
        if (!prevEphRooms || limits.ephemeralRoomsMode === true) {
          deps.chatHistory.splice(0, deps.chatHistory.length);
          void dataManager.saveChatHistory([]).catch(() => {});
        }
      } else {
        deps.pruneRoomChatHistory();
        deps.saveHistory();
      }
      deps.pruneWallPosts();
      deps.saveWallPosts();
      if (messageRetentionLimits.ephemeralPrivateMode !== false) {
        if (!prevEphPm || limits.ephemeralPrivateMode === true) {
          deps.privateChatHistory.clear();
          deps.offlinePrivateMessages.clear();
          void dataManager.savePrivateChatHistory({}).catch(() => {});
          void dataManager.saveOfflinePrivateMessages({}).catch(() => {});
        }
      } else {
        deps.prunePrivateChatHistory();
        deps.savePrivateChatHistory();
      }
      const retentionVersion = deps.computeVersionHash(messageRetentionLimits);
      io.emit('messageRetentionLimitsUpdated', {
        ...messageRetentionLimits,
        version: retentionVersion
      });
      deps.logMonitorEvent(
        'security',
        `تعديل سياسة الرسائل (غرف لحظية: ${messageRetentionLimits.ephemeralRoomsMode !== false ? 'نعم' : 'لا'}، خاص لحظي: ${messageRetentionLimits.ephemeralPrivateMode !== false ? 'نعم' : 'لا'}، غرف: ${messageRetentionLimits.roomMaxMessages}، حائط: ${messageRetentionLimits.wallMaxPosts}، خاص: ${messageRetentionLimits.privateMaxMessages}) بواسطة ${admin.username}`,
        admin.username
      );
      socket.emit('systemAlert', 'تم حفظ وتطبيق إعدادات الدردشة اللحظية وسقف الرسائل بنجاح ✅');
    }
  });

  return { executeRevealNicks, executeGlobalBroadcast };
}

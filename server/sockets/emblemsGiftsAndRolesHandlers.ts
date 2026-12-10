import type { Server as SocketIOServer, Socket } from 'socket.io';
import type {
  ChatRoom,
  ConnectedUser,
  GeneralWelcomeSettings,
  GlobalAppearance,
  MonitorEvent,
  RegisteredMemberInfo,
  RolePermissions,
  StoredMessage,
  UserSession,
  WallPost
} from '../../server.ts';
import type {
  EmblemItem,
  EmblemType,
  EmblemsConfig,
  EmojiSizeSetting
} from '../../src/utils/emblemsSystem.ts';
import {
  DEFAULT_FALCON_AVATAR_ICON,
  DEFAULT_FALCON_CHAT_BANNER
} from '../../src/utils/emblemsSystem.ts';
import type { RoleDefinition } from '../../src/utils/permissions.ts';
import { storageManager, validateMediaMagicBytes } from '../storage/storageAdapter.ts';

export interface EmblemsGiftsAndRolesDeps {
  io: SocketIOServer;
  clientIp: string;
  users: ConnectedUser[];
  registeredMembers: Record<string, RegisteredMemberInfo>;
  activeSessions: Map<string, UserSession>;
  chatHistory: StoredMessage[];
  wallPosts: WallPost[];
  chatRooms: ChatRoom[];
  emblemsConfig: EmblemsConfig;
  getGlobalAppearance: () => GlobalAppearance;
  getGeneralWelcomeSettings: () => GeneralWelcomeSettings;
  getRolesConfig: () => RoleDefinition[];
  setRolesConfig: (next: RoleDefinition[]) => void;
  rolePermissions: Record<string, RolePermissions>;
  findSocketUser: (socketId: string) => ConnectedUser | undefined;
  isSupremeHassan: (userOrRole?: { role?: string } | string | null) => boolean;
  hasPermission: (roleId?: string, permKey?: string) => boolean;
  getRoleLevel: (roleId?: string) => number;
  getRegisteredMember: (username?: string) => { key: string; member: RegisteredMemberInfo } | null;
  sanitizeText: (str?: string | null) => string;
  sanitizeUrl: (url?: string | null) => string;
  sanitizeSafeGiftOrEmblemUrl: (url?: string | null, fallbackIcon?: string) => string;
  canUseLocalMediaFallback: () => boolean;
  toPublicMediaUrl: (url: string) => string;
  ensureMediaUrlNotBase64: (
    url: string | undefined,
    options?: { allowLocalFallback?: boolean; folder?: string }
  ) => Promise<string | undefined>;
  checkHttpRateLimitAsync: (
    bucket: string,
    key: string,
    maxRequests: number,
    windowMs: number
  ) => Promise<boolean>;
  getCurrentTimeString: () => string;
  pruneRoomChatHistory: (roomId?: string) => void;
  saveEmblems: () => Promise<void>;
  saveGlobalAppearance: () => Promise<void>;
  saveGeneralWelcome: () => void;
  saveRolesConfig: () => void;
  saveRolePermissions: () => void;
  saveMembers: () => void;
  saveHistory: () => void;
  saveWallPosts: () => void;
  persistActiveSessions: () => void;
  broadcastRoomUsers: (room: string) => void;
  emitRoomPresenceDelta: (room: string, type: 'join' | 'leave' | 'update', targetUser: ConnectedUser, excludeSocketId?: string) => void;
  broadcastAllUsers: () => void;
  broadcastAllRegisteredMembers: () => void;
  logMonitorEvent: (
    type: MonitorEvent['type'],
    description: string,
    actor: string,
    target?: string
  ) => void;
}

export function attachEmblemsGiftsAndRolesHandlers(
  socket: Socket,
  deps: EmblemsGiftsAndRolesDeps
): void {
  const {
    io,
    clientIp,
    users,
    registeredMembers,
    activeSessions,
    chatHistory,
    wallPosts,
    chatRooms,
    emblemsConfig,
    rolePermissions,
    findSocketUser,
    isSupremeHassan,
    hasPermission,
    getRoleLevel,
    getRegisteredMember,
    sanitizeText,
    sanitizeUrl,
    sanitizeSafeGiftOrEmblemUrl,
    canUseLocalMediaFallback,
    toPublicMediaUrl,
    ensureMediaUrlNotBase64,
    checkHttpRateLimitAsync,
    getCurrentTimeString,
    pruneRoomChatHistory,
    saveEmblems,
    saveGlobalAppearance,
    saveGeneralWelcome,
    saveRolesConfig,
    saveRolePermissions,
    saveMembers,
    saveHistory,
    saveWallPosts,
    persistActiveSessions,
    broadcastRoomUsers,
    emitRoomPresenceDelta,
    broadcastAllUsers,
    broadcastAllRegisteredMembers,
    logMonitorEvent
  } = deps;

  // Emblems & Custom Emojis Listeners
  socket.on('getEmblems', () => {
    socket.emit('emblemsUpdated', emblemsConfig);
  });

  socket.on('addEmblem', async ({
    type,
    title,
    imageUrl,
    targetMember,
    requiredRole
  }: {
    type: EmblemType;
    title: string;
    imageUrl: string;
    targetMember?: string;
    requiredRole?: string;
  }) => {
    const admin = findSocketUser(socket.id);
    if (
      !admin ||
      (!isSupremeHassan(admin) &&
        !hasPermission(admin.role, 'canManageMembershipCatalog') &&
        !(hasPermission(admin.role, 'canAccessControlPanel') && getRoleLevel(admin.role) >= getRoleLevel('admin')))
    ) {
      socket.emit('systemAlert', 'إدارة وإضافة الرموز والألقاب محصورة بطاقم الإدارة.');
      return;
    }
    const safeImageUrl = sanitizeUrl(imageUrl);
    if (!safeImageUrl || !type) {
      socket.emit('systemAlert', 'بيانات الرمز أو رابط الصورة غير صالح.');
      return;
    }

    let shortcut: string | undefined = undefined;
    let codeNumber: number | undefined = undefined;

    if (type === 'emoji') {
      let maxNum = 0;
      emblemsConfig.items.forEach((item) => {
        if (item.type === 'emoji' && item.shortcut) {
          const match = item.shortcut.match(/^ف(\d+)$/);
          if (match) {
            const n = parseInt(match[1], 10);
            if (!isNaN(n) && n > maxNum) maxNum = n;
          }
        }
      });
      const nextNum = maxNum + 1;
      shortcut = `ف${nextNum}`;
      codeNumber = nextNum;
    }

    const newItem: EmblemItem = {
      id: `emblem-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`,
      type,
      title: sanitizeText(title) || (type === 'emoji' ? `فيس ${shortcut}` : type === 'banner' ? 'لقب مصور' : 'رمز'),
      imageUrl: safeImageUrl,
      shortcut,
      codeNumber,
      targetMember: targetMember ? sanitizeText(targetMember) : undefined,
      requiredRole: requiredRole || 'all',
      createdAt: Date.now(),
      createdBy: admin.username
    };

    emblemsConfig.items.unshift(newItem);
    try {
      await saveEmblems();
    } catch {
      emblemsConfig.items.shift();
      socket.emit('systemAlert', 'تعذر حفظ الرمز في قاعدة البيانات. لم يتم اعتماد التغيير.');
      return;
    }
    io.emit('emblemsUpdated', emblemsConfig);
    logMonitorEvent(
      'security',
      `إضافة أصل جديد في قسم الرموز [${type}] ${shortcut ? `(الكود: ${shortcut})` : ''} بواسطة [${admin.username}]`,
      admin.username
    );
    socket.emit('systemAlert', `تمت إضافة ${type === 'emoji' ? `الفيس بنجاح بالكود التلقائي (${shortcut})` : 'الرمز بنجاح'} ✅`);
  });

  socket.on('addEmblemsBatch', async ({
    items
  }: {
    items: Array<{
      type: EmblemType;
      title?: string;
      imageUrl: string;
      targetMember?: string;
      requiredRole?: string;
    }>;
  }) => {
    const admin = findSocketUser(socket.id);
    if (
      !admin ||
      (!isSupremeHassan(admin) &&
        !hasPermission(admin.role, 'canManageMembershipCatalog') &&
        !(hasPermission(admin.role, 'canAccessControlPanel') && getRoleLevel(admin.role) >= getRoleLevel('admin')))
    ) {
      socket.emit('systemAlert', 'إدارة وإضافة الرموز والألقاب محصورة بطاقم الإدارة.');
      return;
    }
    if (!Array.isArray(items) || items.length === 0) {
      socket.emit('systemAlert', 'لم يتم تحديد أي عناصر لإضافتها.');
      return;
    }

    const cappedItems = items.slice(0, 100);
    let maxEmojiNum = 0;
    emblemsConfig.items.forEach((item) => {
      if (item.type === 'emoji' && item.shortcut) {
        const match = item.shortcut.match(/^ف(\d+)$/);
        if (match) {
          const n = parseInt(match[1], 10);
          if (!isNaN(n) && n > maxEmojiNum) maxEmojiNum = n;
        }
      }
    });

    const createdItems: EmblemItem[] = [];
    const emojiShortcuts: string[] = [];

    for (let i = 0; i < cappedItems.length; i++) {
      const entry = cappedItems[i];
      if (!entry || !entry.type) continue;
      const safeImageUrl = sanitizeUrl(entry.imageUrl);
      if (!safeImageUrl) continue;

      let shortcut: string | undefined = undefined;
      let codeNumber: number | undefined = undefined;
      if (entry.type === 'emoji') {
        maxEmojiNum += 1;
        shortcut = `ف${maxEmojiNum}`;
        codeNumber = maxEmojiNum;
        emojiShortcuts.push(shortcut);
      }

      createdItems.push({
        id: `emblem-${Date.now()}-${i}-${Math.random().toString(36).substring(2, 6)}`,
        type: entry.type,
        title:
          sanitizeText(entry.title || '') ||
          (entry.type === 'emoji' ? `فيس ${shortcut}` : entry.type === 'banner' ? 'لقب مصور' : 'رمز'),
        imageUrl: safeImageUrl,
        shortcut,
        codeNumber,
        targetMember: entry.targetMember ? sanitizeText(entry.targetMember) : undefined,
        requiredRole: entry.requiredRole || 'all',
        createdAt: Date.now() + i,
        createdBy: admin.username
      });
    }

    if (createdItems.length === 0) {
      socket.emit('systemAlert', 'تعذر حفظ العناصر — روابط الصور غير صالحة.');
      return;
    }

    for (let i = createdItems.length - 1; i >= 0; i--) {
      emblemsConfig.items.unshift(createdItems[i]);
    }

    try {
      await saveEmblems();
    } catch {
      emblemsConfig.items.splice(0, createdItems.length);
      socket.emit('systemAlert', 'تعذر حفظ الرموز في قاعدة البيانات. لم يتم اعتماد التغيير.');
      return;
    }

    io.emit('emblemsUpdated', emblemsConfig);
    const primaryType = createdItems[0].type;
    logMonitorEvent(
      'security',
      `إضافة دفعة من (${createdItems.length}) أصل في قسم الرموز [${primaryType}] بواسطة [${admin.username}]`,
      admin.username
    );
    if (emojiShortcuts.length > 0 && emojiShortcuts.length === createdItems.length) {
      const rangeLabel =
        emojiShortcuts.length === 1
          ? emojiShortcuts[0]
          : `${emojiShortcuts[0]} .. ${emojiShortcuts[emojiShortcuts.length - 1]}`;
      socket.emit('systemAlert', `تم رفع وإضافة ${createdItems.length} فيس بنجاح بالأكواد التسلسلية (${rangeLabel}) ✅`);
    } else {
      socket.emit('systemAlert', `تم رفع وإضافة ${createdItems.length} عنصر إلى مكتبة الرموز بنجاح ✅`);
    }
  });

  socket.on('deleteEmblem', async ({ id }: { id: string }) => {
    const admin = findSocketUser(socket.id);
    if (
      !admin ||
      (!isSupremeHassan(admin) &&
        !hasPermission(admin.role, 'canManageMembershipCatalog') &&
        !(hasPermission(admin.role, 'canAccessControlPanel') && getRoleLevel(admin.role) >= getRoleLevel('admin')))
    ) {
      socket.emit('systemAlert', 'حذف الرموز محصور بطاقم الإدارة.');
      return;
    }
    const previousItems = emblemsConfig.items;
    emblemsConfig.items = previousItems.filter((item) => item.id !== id);
    if (emblemsConfig.items.length !== previousItems.length) {
      try {
        await saveEmblems();
      } catch {
        emblemsConfig.items = previousItems;
        socket.emit('systemAlert', 'تعذر حفظ حذف الرمز في قاعدة البيانات.');
        return;
      }
      io.emit('emblemsUpdated', emblemsConfig);
      logMonitorEvent('security', `حذف رمز بواسطة [${admin.username}]`, admin.username);
      socket.emit('systemAlert', 'تم حذف الرمز بنجاح 🗑️');
    }
  });

  socket.on('updateEmblemEmojiSize', async ({ emojiSize }: { emojiSize: EmojiSizeSetting }) => {
    const admin = findSocketUser(socket.id);
    if (
      !admin ||
      (!isSupremeHassan(admin) &&
        !hasPermission(admin.role, 'canManageMembershipCatalog') &&
        !(hasPermission(admin.role, 'canAccessControlPanel') && getRoleLevel(admin.role) >= getRoleLevel('admin')))
    ) {
      socket.emit('systemAlert', 'تعديل حجم الفيسات محصور بالإدارة.');
      return;
    }
    if (['small', 'default', 'large'].includes(emojiSize)) {
      const previousEmojiSize = emblemsConfig.emojiSize;
      emblemsConfig.emojiSize = emojiSize;
      try {
        await saveEmblems();
      } catch {
        emblemsConfig.emojiSize = previousEmojiSize;
        socket.emit('systemAlert', 'تعذر حفظ حجم الرموز في قاعدة البيانات.');
        return;
      }
      io.emit('emblemsUpdated', emblemsConfig);
      logMonitorEvent('security', `تعديل حجم عرض الفيسات إلى [${emojiSize}] بواسطة [${admin.username}]`, admin.username);
      socket.emit(
        'systemAlert',
        `تم ضبط حجم الفيسات الافتراضي إلى (${emojiSize === 'small' ? 'صغير' : emojiSize === 'large' ? 'كبير' : 'افتراضي'}) بنجاح 📏`
      );
    }
  });

  socket.on(
    'updateFalconAssets',
    async ({
      falconChatBanner,
      falconAvatarIcon
    }: {
      falconChatBanner?: string;
      falconAvatarIcon?: string;
    }) => {
      const admin = findSocketUser(socket.id);
      if (
        !admin ||
        (!isSupremeHassan(admin) &&
          !hasPermission(admin.role, 'canChangeGlobalTheme') &&
          !(hasPermission(admin.role, 'canAccessControlPanel') && getRoleLevel(admin.role) >= getRoleLevel('admin')))
      ) {
        socket.emit('systemAlert', 'تعديل بنر الشات وأيقونة الصقر محصور بطاقم الإدارة.');
        return;
      }

      const persistFalconAsset = async (value: string | undefined, fallback: string, filename: string) => {
        if (!value || typeof value !== 'string') return fallback;
        const trimmed = value.trim();
        if (!trimmed) return fallback;
        if (trimmed.startsWith('data:')) {
          if (/^data:image\/svg\+xml/i.test(trimmed)) {
            return sanitizeSafeGiftOrEmblemUrl(trimmed, fallback) || fallback;
          }
          if (trimmed.length > 14 * 1024 * 1024) return fallback;
          const match = trimmed.match(/^data:([^;]+);base64,(.+)$/);
          if (match) {
            const mime = match[1].trim().toLowerCase();
            if (!/^image\/(?:png|jpeg|jpg|webp|gif)$/i.test(mime)) {
              return fallback;
            }
            const rawBuffer = Buffer.from(match[2], 'base64');
            if (!rawBuffer.length || rawBuffer.length > 10 * 1024 * 1024 || !validateMediaMagicBytes(rawBuffer)) {
              return fallback;
            }

            const uploaded = await storageManager.saveBuffer(rawBuffer, filename, mime, 'falcon-assets', {
              allowLocalFallback: canUseLocalMediaFallback()
            });
            if (uploaded.success && uploaded.url) {
              return toPublicMediaUrl(uploaded.url);
            }
            return fallback;
          }
          return fallback;
        }
        return sanitizeUrl(trimmed) || fallback;
      };

      const globalAppearance = deps.getGlobalAppearance();
      let changed = false;
      if (falconChatBanner !== undefined) {
        emblemsConfig.falconChatBanner = await persistFalconAsset(
          falconChatBanner,
          DEFAULT_FALCON_CHAT_BANNER,
          'falcon-chat-banner.png'
        );
        globalAppearance.bannerUrl = emblemsConfig.falconChatBanner;
        changed = true;
      }
      if (falconAvatarIcon !== undefined) {
        emblemsConfig.falconAvatarIcon = await persistFalconAsset(
          falconAvatarIcon,
          DEFAULT_FALCON_AVATAR_ICON,
          'falcon-avatar-icon.png'
        );
        globalAppearance.logoUrl = emblemsConfig.falconAvatarIcon;
        changed = true;
      }

      if (changed) {
        try {
          await Promise.all([saveEmblems(), saveGlobalAppearance()]);
        } catch {
          socket.emit('systemAlert', 'تعذر حفظ الصور وإعدادات المظهر في قاعدة البيانات. لم يتم اعتماد التغيير.');
          return;
        }
        io.emit('emblemsUpdated', emblemsConfig);
        io.emit('falconAssetsUpdated', {
          falconChatBanner: emblemsConfig.falconChatBanner,
          falconAvatarIcon: emblemsConfig.falconAvatarIcon
        });
        io.emit('globalAppearanceUpdated', globalAppearance);
        logMonitorEvent(
          'security',
          `تحديث بنر الشات أو أيقونة صقر حسان برو الرسمية بواسطة [${admin.username}]`,
          admin.username
        );
        socket.emit('systemAlert', 'تم حفظ وتطبيق بنر الشات وأيقونة الصقر بنجاح على كامل النظام 🦅✨');
      }
    }
  );

  socket.on('assignMemberBanner', async ({ username, bannerUrl }: { username: string; bannerUrl?: string }) => {
    const actor = users.find((u) => u.id === socket.id);
    if (!actor || actor.role === 'guest') return;
    if (actor.isJailed || actor.isTextMuted) {
      socket.emit('systemAlert', 'لا يمكنك تعديل البنر أثناء التقييد الإداري.');
      return;
    }
    const cleanUser = sanitizeText(username)?.trim();
    if (!cleanUser) return;

    const canAssign = isSupremeHassan(actor) || hasPermission(actor.role, 'canAssignBanner');

    if (!canAssign) {
      socket.emit('systemAlert', 'تعيين البنر محصور بطاقم الإدارة أو الرتب الممنوحة هذه الصلاحية.');
      return;
    }
    if (!(await checkHttpRateLimitAsync('assignBanner', actor.username.toLowerCase(), 6, 60_000))) {
      socket.emit('systemAlert', '⏳ يرجى الانتظار قليلاً قبل تحديث بنر عضو آخر.');
      return;
    }

    const rawBanner = typeof bannerUrl === 'string' ? bannerUrl.trim() : '';
    let cleanBannerUrl: string | undefined;
    if (rawBanner) {
      const persisted = await ensureMediaUrlNotBase64(rawBanner, { allowLocalFallback: true, folder: 'banners' });
      if (!persisted) {
        socket.emit('systemAlert', 'رابط البنر غير صالح أو غير آمن.');
        return;
      }
      cleanBannerUrl = persisted;
    }

    users.forEach((u) => {
      if (u.username.toLowerCase() === cleanUser.toLowerCase()) {
        u.nameBannerUrl = cleanBannerUrl;
      }
    });

    const regFoundBanner = getRegisteredMember(cleanUser);
    if (regFoundBanner) {
      regFoundBanner.member.nameBannerUrl = cleanBannerUrl;
      saveMembers();
    }

    chatHistory.forEach((msg) => {
      if (msg.username.toLowerCase() === cleanUser.toLowerCase()) {
        msg.nameBannerUrl = cleanBannerUrl;
      }
    });
    saveHistory();

    wallPosts.forEach((post) => {
      let modified = false;
      if (post.username.toLowerCase() === cleanUser.toLowerCase()) {
        post.nameBannerUrl = cleanBannerUrl;
        modified = true;
      }
      if (post.comments) {
        post.comments.forEach((cm) => {
          if (cm.username.toLowerCase() === cleanUser.toLowerCase()) {
            cm.nameBannerUrl = cleanBannerUrl;
            modified = true;
          }
        });
      }
      if (modified) {
        post.updatedAt = Date.now();
      }
    });
    saveWallPosts();

    io.emit('userStyleUpdated', {
      username: cleanUser,
      nameBannerUrl: cleanBannerUrl
    });

    const targetUser = users.find((u) => u.username.toLowerCase() === cleanUser.toLowerCase());
    if (targetUser?.room) {
      emitRoomPresenceDelta(targetUser.room, 'update', targetUser);
    }

    logMonitorEvent(
      'role',
      `${cleanBannerUrl ? 'تثبيت بنر مصور' : 'إزالة البنر المصور'} لـ [${cleanUser}] بواسطة [${actor.username}]`,
      actor.username,
      cleanUser
    );
    socket.emit(
      'systemAlert',
      cleanBannerUrl ? `تم تثبيت البنر المصور لـ [${cleanUser}] بنجاح 🌟` : `تمت إزالة البنر المصور لـ [${cleanUser}] والعودة للاسم النصي.`
    );
  });

  socket.on('grantMemberGift', ({ username, giftUrl, giftTitle }: { username: string; giftUrl: string; giftTitle?: string }) => {
    const actor = users.find((u) => u.id === socket.id);
    if (!actor || (!isSupremeHassan(actor) && !hasPermission(actor.role, 'canAssignBadge'))) {
      socket.emit('systemAlert', 'منح الأوسمة والهدايا للأعضاء محصور بطاقم الإدارة أو الرتب الممنوحة هذه الصلاحية.');
      return;
    }
    const cleanUser = sanitizeText(username)?.trim();
    if (!cleanUser || !giftUrl) return;
    const cleanGiftUrl = sanitizeSafeGiftOrEmblemUrl(giftUrl);
    if (!cleanGiftUrl) {
      socket.emit('systemAlert', 'رابط الوسام أو الهدية غير صالح.');
      return;
    }

    const regGiftFound = getRegisteredMember(cleanUser);
    const liveGiftMatches = users.filter((u) => u.username.toLowerCase() === cleanUser.toLowerCase());
    if (!regGiftFound && liveGiftMatches.length === 0) {
      socket.emit('systemAlert', 'لم يتم العثور على هذا العضو.');
      return;
    }

    liveGiftMatches.forEach((u) => {
      if (!u.giftBadges) u.giftBadges = [];
      if (!u.giftBadges.includes(cleanGiftUrl)) {
        u.giftBadges.push(cleanGiftUrl);
      }
    });

    if (regGiftFound) {
      if (!regGiftFound.member.giftBadges) regGiftFound.member.giftBadges = [];
      if (!regGiftFound.member.giftBadges.includes(cleanGiftUrl)) {
        regGiftFound.member.giftBadges.push(cleanGiftUrl);
      }
      saveMembers();
    }

    const updatedGiftBadges = regGiftFound?.member.giftBadges || liveGiftMatches[0]?.giftBadges || [cleanGiftUrl];
    io.emit('userStyleUpdated', {
      username: regGiftFound?.key || cleanUser,
      giftBadges: updatedGiftBadges
    });
    const targetUser = liveGiftMatches[0];
    if (targetUser?.room) {
      emitRoomPresenceDelta(targetUser.room, 'update', targetUser);
    }

    logMonitorEvent('likes', `منح هدية/وسام شرفي [${giftTitle || 'وسام'}] لـ [${cleanUser}] بواسطة [${actor.username}]`, actor.username, cleanUser);
    socket.emit('systemAlert', `تم منح الوسام الشرفي لـ [${cleanUser}] بنجاح 🎖️`);
  });

  socket.on('removeMemberGift', ({ username, giftUrl }: { username: string; giftUrl: string }) => {
    const actor = users.find((u) => u.id === socket.id);
    if (!actor || (!isSupremeHassan(actor) && !hasPermission(actor.role, 'canAssignBadge'))) {
      socket.emit('systemAlert', 'حذف أوسمة الأعضاء محصور بطاقم الإدارة.');
      return;
    }
    const cleanUser = sanitizeText(username)?.trim();
    if (!cleanUser || !giftUrl) return;

    users.forEach((u) => {
      if (u.username.toLowerCase() === cleanUser.toLowerCase() && u.giftBadges) {
        u.giftBadges = u.giftBadges.filter((g) => g !== giftUrl);
      }
    });

    const regRemoveFound = getRegisteredMember(cleanUser);
    if (regRemoveFound?.member.giftBadges) {
      regRemoveFound.member.giftBadges = regRemoveFound.member.giftBadges.filter((g) => g !== giftUrl);
      saveMembers();
    }

    io.emit('userStyleUpdated', {
      username: regRemoveFound?.key || cleanUser,
      giftBadges: regRemoveFound?.member.giftBadges || []
    });
    const targetUser = users.find((u) => u.username.toLowerCase() === cleanUser.toLowerCase());
    if (targetUser?.room) {
      emitRoomPresenceDelta(targetUser.room, 'update', targetUser);
    }

    socket.emit('systemAlert', `تمت إزالة الوسام الشرفي من [${cleanUser}].`);
  });

  socket.on('sendMemberGift', ({
    targetUsername,
    giftUrl,
    giftTitle,
    giftName,
    giftIcon,
    giftMessage,
    giftCost
  }: {
    targetUsername: string;
    giftUrl?: string;
    giftTitle?: string;
    giftName?: string;
    giftIcon?: string;
    giftMessage?: string;
    giftCost?: number;
  }) => {
    const actor = users.find((u) => u.id === socket.id);
    if (!actor || actor.isJailed) return;
    const nowGift = Date.now();
    const lastGiftAt = actor._lastGiftSentAt || 0;
    if (nowGift - lastGiftAt < 2000) {
      socket.emit('systemAlert', '⏳ يرجى الانتظار ثانيتين بين إرسال الهدايا.');
      return;
    }
    const cleanTarget = sanitizeText(targetUsername)?.trim();
    const resolvedTitle = giftTitle || giftName || 'هدية فاخرة';
    const cleanGiftUrl = sanitizeSafeGiftOrEmblemUrl(giftUrl, giftIcon || '🎁');
    if (!cleanTarget || !cleanGiftUrl) {
      socket.emit('systemAlert', 'بيانات الهدية أو الرابط غير صالحة.');
      return;
    }

    const targetOnline = users.find((u) => u.username.toLowerCase() === cleanTarget.toLowerCase());
    const regFound = getRegisteredMember(cleanTarget);
    if (!targetOnline && !regFound) {
      socket.emit('systemAlert', 'المستخدم المستهدف غير موجود.');
      return;
    }
    const resolvedTargetName = regFound?.key || targetOnline?.username || cleanTarget;

    const parsedCost = Number.isFinite(Number(giftCost)) ? Math.min(10000000, Math.max(0, Math.floor(Number(giftCost)))) : 0;
    if (parsedCost > 0) {
      if ((actor.points || 0) < parsedCost) {
        socket.emit('systemAlert', `رصيد نقاطك (${actor.points || 0}) غير كافٍ لإرسال هذه الهدية (تكلفتها ${parsedCost} نقطة).`);
        return;
      }
      actor.points = (actor.points || 0) - parsedCost;
      const regActor = getRegisteredMember(actor.username)?.member;
      if (regActor) {
        regActor.points = actor.points;
        saveMembers();
      }
      socket.emit('userPointsUpdated', {
        points: actor.points,
        reason: `إهداء ${(sanitizeText(resolvedTitle) || 'هدية').slice(0, 60)}`,
        added: -parsedCost
      });
    }
    actor._lastGiftSentAt = nowGift;

    users.forEach((u) => {
      if (u.username.toLowerCase() === resolvedTargetName.toLowerCase()) {
        if (!u.giftBadges) u.giftBadges = [];
        u.giftBadges = [cleanGiftUrl, ...u.giftBadges.filter((g) => g !== cleanGiftUrl)].slice(0, 30);
      }
    });

    if (regFound) {
      if (!regFound.member.giftBadges) regFound.member.giftBadges = [];
      regFound.member.giftBadges = [cleanGiftUrl, ...regFound.member.giftBadges.filter((g) => g !== cleanGiftUrl)].slice(0, 30);
      saveMembers();
    }

    const finalGifts = regFound?.member.giftBadges || targetOnline?.giftBadges || [cleanGiftUrl];
    let giftSessionsDirty = false;
    for (const sess of activeSessions.values()) {
      if (!sess.user?.username) continue;
      const sessLower = sess.user.username.toLowerCase();
      if (parsedCost > 0 && sessLower === actor.username.toLowerCase()) {
        sess.user.points = actor.points;
        giftSessionsDirty = true;
      }
      if (sessLower === resolvedTargetName.toLowerCase()) {
        sess.user.giftBadges = finalGifts;
        giftSessionsDirty = true;
      }
    }
    if (giftSessionsDirty) persistActiveSessions();
    io.emit('userStyleUpdated', {
      username: resolvedTargetName,
      giftBadges: finalGifts
    });

    if (targetOnline?.room) {
      emitRoomPresenceDelta(targetOnline.room, 'update', targetOnline);
    }
    broadcastAllUsers();

    const cleanTitle = (sanitizeText(resolvedTitle) || 'هدية فاخرة').slice(0, 60);
    const cleanMsg = giftMessage ? (sanitizeText(giftMessage)?.trim() || '').slice(0, 200) : '';

    for (const s of io.sockets.sockets.values()) {
      const sUser = users.find((u) => u.id === s.id);
      if (sUser && sUser.username.toLowerCase() === resolvedTargetName.toLowerCase()) {
        s.emit('giftReceivedAlert', {
          fromUsername: actor.username,
          fromAvatar: actor.avatarUrl,
          giftTitle: cleanTitle,
          giftUrl: cleanGiftUrl,
          giftMessage: cleanMsg || 'مع خالص التقدير والمودة 🌹'
        });
      }
    }

    const targetRoom = actor.room || targetOnline?.room || 'الغرفة العامة';
    const giftAnnouncementText = `🎁✨ أهدى [${actor.username}] هدية فاخرة [${cleanTitle}] إلى صاحب الحساب المحترم [${resolvedTargetName}]!${cleanMsg ? `\n💌 الإهداء: "${cleanMsg}"` : ''}`;

    const announcementMsg: StoredMessage = {
      id: `gift-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
      room: targetRoom,
      username: 'نظام الهدايا 🎁',
      avatarUrl: cleanGiftUrl,
      text: giftAnnouncementText,
      time: getCurrentTimeString(),
      timestamp: Date.now(),
      badge: 'إهداء هدية 🎁',
      badgeColor: 'bg-gradient-to-r from-amber-500 via-rose-500 to-amber-600 text-white shadow-xs',
      nameColor: '#d97706',
      isGiftAnnouncement: true,
      giftBadges: [cleanGiftUrl],
      giftInfo: {
        fromUsername: actor.username,
        toUsername: resolvedTargetName,
        giftTitle: cleanTitle,
        giftUrl: cleanGiftUrl,
        giftMessage: cleanMsg
      }
    };

    chatHistory.push(announcementMsg);
    pruneRoomChatHistory(targetRoom);
    saveHistory();

    io.to(targetRoom).emit('message', announcementMsg);

    logMonitorEvent('likes', `أهدى [${actor.username}] هدية [${cleanTitle}] إلى [${resolvedTargetName}]`, actor.username, resolvedTargetName);
    socket.emit('systemAlert', `تم إهداء وتثبيت [${cleanTitle}] لـ [${resolvedTargetName}] بنجاح 🎁✨`);
  });

  socket.on('setActiveMemberGift', ({ username, giftUrl }: { username: string; giftUrl: string }) => {
    const actor = users.find((u) => u.id === socket.id);
    if (!actor) return;
    const cleanUser = sanitizeText(username)?.trim();
    const cleanGiftUrl = sanitizeSafeGiftOrEmblemUrl(giftUrl);
    if (!cleanUser || !cleanGiftUrl) return;
    const isAdminActor = isSupremeHassan(actor) || hasPermission(actor.role, 'canAssignBadge');
    if (actor.username.toLowerCase() !== cleanUser.toLowerCase() && !isAdminActor) {
      return;
    }

    const regPinFound = getRegisteredMember(cleanUser);
    if (!isAdminActor) {
      const ownedBadges = [
        ...(Array.isArray(actor.giftBadges) ? actor.giftBadges : []),
        ...(Array.isArray(regPinFound?.member.giftBadges) ? regPinFound!.member.giftBadges : [])
      ];
      if (!ownedBadges.includes(cleanGiftUrl)) {
        socket.emit('systemAlert', 'لا يمكنك تثبيت هدية غير موجودة في قائمة هداياك المستلمة.');
        return;
      }
    }

    users.forEach((u) => {
      if (u.username.toLowerCase() === cleanUser.toLowerCase()) {
        if (!u.giftBadges) u.giftBadges = [];
        u.giftBadges = [cleanGiftUrl, ...u.giftBadges.filter((g) => g !== cleanGiftUrl)].slice(0, 30);
      }
    });

    if (regPinFound?.member.giftBadges) {
      regPinFound.member.giftBadges = [cleanGiftUrl, ...regPinFound.member.giftBadges.filter((g) => g !== cleanGiftUrl)].slice(0, 30);
      saveMembers();
    }

    io.emit('userStyleUpdated', {
      username: regPinFound?.key || cleanUser,
      giftBadges: regPinFound?.member.giftBadges || [cleanGiftUrl]
    });
    broadcastAllUsers();
    socket.emit('systemAlert', 'تم تثبيت هديتك المرافقة لاسمك بنجاح 🎁✨');
  });

  // General Welcome Settings Listeners
  socket.on('getGeneralWelcome', () => {
    socket.emit('generalWelcomeUpdated', deps.getGeneralWelcomeSettings());
  });

  socket.on('updateGeneralWelcome', ({ enabled, message, title }: Partial<GeneralWelcomeSettings>) => {
    const admin = findSocketUser(socket.id);
    if (
      !admin ||
      (!isSupremeHassan(admin) &&
        !hasPermission(admin.role, 'canChangeGlobalTheme') &&
        !(hasPermission(admin.role, 'canAccessControlPanel') && getRoleLevel(admin.role) >= getRoleLevel('admin')))
    ) {
      socket.emit('systemAlert', 'تعديل رسائل الترحيب العامة محصور بطاقم الإدارة.');
      return;
    }
    const generalWelcomeSettings = deps.getGeneralWelcomeSettings();
    if (enabled !== undefined) generalWelcomeSettings.enabled = Boolean(enabled);
    if (message !== undefined) generalWelcomeSettings.message = sanitizeText(message);
    if (title !== undefined) generalWelcomeSettings.title = sanitizeText(title);
    saveGeneralWelcome();
    io.emit('generalWelcomeUpdated', generalWelcomeSettings);
    logMonitorEvent('security', `تحديث رسالة الترحيب العامة للشات بواسطة ${admin.username}`, admin.username);
    socket.emit('systemAlert', 'تم حفظ وتحديث الرسالة الترحيبية العامة بنجاح ✅');
  });

  // Role Config & Permissions Listeners
  socket.on('getRolesConfig', () => {
    socket.emit('rolesConfigUpdated', deps.getRolesConfig());
    socket.emit('rolePermissionsUpdated', rolePermissions);
  });

  socket.on('saveRole', ({ role, permissions }: { role: RoleDefinition; permissions?: Partial<RolePermissions> }) => {
    const admin = findSocketUser(socket.id);
    if (!admin) {
      socket.emit('systemAlert', 'يجب تسجيل الدخول أولاً لإدارة الرتب.');
      return;
    }

    const actorLevel = getRoleLevel(admin.role);

    if (!isSupremeHassan(admin) && !hasPermission(admin.role, 'canManagePermissions') && !hasPermission(admin.role, 'canManageRoles')) {
      socket.emit('systemAlert', 'عفواً، ليست لديك صلاحية إدارة وتعديل الرتب.');
      return;
    }

    if (!role || !role.id || !role.name) {
      socket.emit('systemAlert', 'يرجى إدخال اسم الرتبة ورقمها كاملاً.');
      return;
    }

    const rolesConfig = deps.getRolesConfig();
    const cleanId = typeof role.id === 'string' ? role.id.trim().toLowerCase() : '';
    if (!cleanId || cleanId === '__proto__' || cleanId === 'constructor' || cleanId === 'prototype' || !/^[a-z0-9_-]{2,24}$/.test(cleanId)) {
      socket.emit('systemAlert', 'معرف الرتبة غير صالح (يجب أن يكون من أحرف إنجليزية أو أرقام بطول 2 إلى 24).');
      return;
    }
    const cleanName = sanitizeText(role.name.trim());
    const cleanLevel = typeof role.level === 'number' ? role.level : parseInt(String(role.level)) || 10;

    const existing = rolesConfig.find((r) => r.id === cleanId);
    if (!isSupremeHassan(admin)) {
      if (cleanId === admin.role.toLowerCase()) {
        socket.emit('systemAlert', '🚫 حماية الرتب: لا يمكنك تعديل بيانات أو رقم رتبتك الخاصة! يستطيع ذلك فقط من هو أعلى منك رتبة.');
        return;
      }
      if (existing && existing.level >= actorLevel) {
        socket.emit('systemAlert', `🚫 حماية الرتب: لا يمكنك تعديل رتبة مساوية لك أو أعلى منك في المستوى (مستواها: ${existing.level}، مستواك: ${actorLevel})!`);
        return;
      }
      if (cleanLevel >= actorLevel) {
        socket.emit('systemAlert', `🚫 حماية الرتب: لا يمكنك تعيين رقم رتبة (${cleanLevel}) مساوٍ أو أعلى من رقم رتبتك (${actorLevel})! يجب أن يكون أقل منك.`);
        return;
      }
    }

    const safePermKeys = new Set([
      'canSendText', 'canSendMedia', 'canSendVoiceNotes', 'canDeleteMessage', 'canDeleteMessages',
      'canPinMessage', 'canClearRoomChat', 'canLockRoom', 'canSetSlowMode', 'canChangeRoomSettings',
      'canEditRoomBanner', 'canTakeMic', 'canPullMic', 'canMuteVoice', 'canLockVoice', 'canStartLive', 'canWatchTogether', 'canPullWatchTogether',
      'canWarn', 'canMute', 'canMuteText', 'canKick', 'canTempBan', 'canBan', 'canUnban', 'canJail',
      'canUnjail', 'canEditMemberProfile', 'canEditMemberData', 'canDeleteAvatar', 'canEditLikes',
      'canEditPoints', 'canAssignBanner', 'canAssignBadge', 'canManageRoyalEntry', 'canManageWaitingRoom', 'canUseAvatarFrame', 'canUseMemberBg',
      'canManageMembershipCatalog', 'canChangeMemberPassword', 'canMoveUsers', 'canChangeRoles',
      'canManagePermissions', 'canManageRoles', 'canDeleteAccounts', 'canDeleteAccount',
      'canAccessControlPanel', 'canFilter', 'canManageFilterWords', 'canRevealNicks',
      'canViewAuditLogs', 'canClearAuditLogs', 'canBroadcast', 'canGhostLogin',
      'canManageShortcuts', 'canChangeGlobalTheme', 'canPostWall', 'canDeleteWallPost',
      'canPrivateChat', 'canPrivateCall', 'canManageRooms', 'canCreateRooms'
    ]);
    const sanitizePermissionPatch = (rawPerms?: Partial<RolePermissions>): Partial<RolePermissions> => {
      const cleaned: Partial<RolePermissions> = {};
      if (!rawPerms || typeof rawPerms !== 'object') return cleaned;
      for (const [k, v] of Object.entries(rawPerms)) {
        if (safePermKeys.has(k) && typeof v === 'boolean') {
          cleaned[k] = v;
        }
      }
      return cleaned;
    };

    const existingIdx = rolesConfig.findIndex((r) => r.id === cleanId);
    if (existingIdx !== -1) {
      rolesConfig[existingIdx].name = cleanName;
      rolesConfig[existingIdx].level = cleanLevel;
      if (role.badgeColor) rolesConfig[existingIdx].badgeColor = sanitizeText(role.badgeColor).slice(0, 120);
    } else {
      rolesConfig.push({
        id: cleanId,
        name: cleanName,
        level: cleanLevel,
        badgeColor: (role.badgeColor ? sanitizeText(role.badgeColor).slice(0, 120) : '') || 'bg-amber-600 text-white',
        isSystem: false
      });
    }

    rolesConfig.sort((a, b) => b.level - a.level);
    saveRolesConfig();

    if (!rolePermissions[cleanId]) {
      rolePermissions[cleanId] = {
        canSendText: true,
        canSendMedia: true,
        canSendVoiceNotes: true,
        canTakeMic: true,
        canPostWall: true,
        canPrivateChat: true,
        canPrivateCall: true,
        canFilter: false,
        canDeleteMessage: false,
        canDeleteMessages: false,
        canPinMessage: false,
        canClearRoomChat: false,
        canLockRoom: false,
        canSetSlowMode: false,
        canChangeRoomSettings: false,
        canEditRoomBanner: false,
        canManageRooms: false,
        canCreateRooms: false,
        canPullMic: false,
        canMuteVoice: false,
        canLockVoice: false,
        canStartLive: false,
        canWatchTogether: false,
        canPullWatchTogether: false,
        canWarn: false,
        canMute: false,
        canMuteText: false,
        canKick: false,
        canTempBan: false,
        canBan: false,
        canUnban: false,
        canJail: false,
        canUnjail: false,
        canEditMemberProfile: false,
        canEditMemberData: false,
        canDeleteAvatar: false,
        canEditLikes: false,
        canEditPoints: false,
        canAssignBanner: false,
        canAssignBadge: false,
        canManageRoyalEntry: false,
        canManageWaitingRoom: false,
        canUseAvatarFrame: false,
        canUseMemberBg: false,
        canManageMembershipCatalog: false,
        canChangeMemberPassword: false,
        canMoveUsers: false,
        canChangeRoles: false,
        canManagePermissions: false,
        canManageRoles: false,
        canDeleteAccounts: false,
        canDeleteAccount: false,
        canAccessControlPanel: false,
        canManageFilterWords: false,
        canRevealNicks: false,
        canViewAuditLogs: false,
        canClearAuditLogs: false,
        canBroadcast: false,
        canGhostLogin: false,
        canManageShortcuts: false,
        canChangeGlobalTheme: false,
        canDeleteWallPost: false
      };
    }

    if (permissions) {
      const cleanPerms = sanitizePermissionPatch(permissions);
      rolePermissions[cleanId] = {
        ...rolePermissions[cleanId],
        ...cleanPerms
      };
      saveRolePermissions();
    }

    io.emit('rolesConfigUpdated', rolesConfig);
    io.emit('rolePermissionsUpdated', rolePermissions);
    logMonitorEvent('role', `تم حفظ وتعديل الرتبة [${cleanName}] (الرقم: ${cleanLevel}) بواسطة ${admin.username}`, admin.username);
    socket.emit('systemAlert', `تم حفظ وتحديث الرتبة [${cleanName}] بنجاح ✅`);
    broadcastAllUsers();
    for (const r of chatRooms) {
      broadcastRoomUsers(r.id);
    }
  });

  socket.on('deleteRole', ({ roleId }: { roleId: string }) => {
    const admin = findSocketUser(socket.id);
    if (!admin) {
      socket.emit('systemAlert', 'يجب تسجيل الدخول أولاً.');
      return;
    }
    const rolesConfig = deps.getRolesConfig();
    const cleanId = (roleId || '').trim().toLowerCase();
    const targetRole = rolesConfig.find((r) => r.id === cleanId);
    if (!targetRole) {
      socket.emit('systemAlert', 'الرتبة غير موجودة.');
      return;
    }
    if (targetRole.isSystem || ['hassan', 'admin', 'super', 'member', 'guest'].includes(cleanId)) {
      socket.emit('systemAlert', 'لا يمكن حذف الرتب الأساسية للنظام.');
      return;
    }

    const actorLevel = getRoleLevel(admin.role);

    if (!isSupremeHassan(admin) && !hasPermission(admin.role, 'canManagePermissions') && !hasPermission(admin.role, 'canManageRoles')) {
      socket.emit('systemAlert', 'عفواً، ليست لديك صلاحية حذف الرتب.');
      return;
    }
    if (!isSupremeHassan(admin) && (cleanId === admin.role.toLowerCase() || targetRole.level >= actorLevel)) {
      socket.emit(
        'systemAlert',
        `🚫 حماية الرتب: لا يمكنك حذف رتبتك الخاصة أو رتبة مساوية أو أعلى منك (مستواها: ${targetRole.level}، مستواك: ${actorLevel})!`
      );
      return;
    }

    const updatedRoles = rolesConfig.filter((r) => r.id !== cleanId);
    deps.setRolesConfig(updatedRoles);
    delete rolePermissions[cleanId];
    saveRolesConfig();
    saveRolePermissions();

    let membersReassigned = 0;
    for (const m of Object.values(registeredMembers)) {
      if (m.role?.toLowerCase() === cleanId) {
        m.role = 'member';
        membersReassigned++;
      }
    }
    if (membersReassigned > 0) saveMembers();

    for (const u of users) {
      if (u.role?.toLowerCase() === cleanId) {
        u.role = 'member';
        io.to(u.id).emit('userRoleUpdated', { role: 'member' });
      }
    }
    for (const sess of activeSessions.values()) {
      if (sess.user && sess.user.role?.toLowerCase() === cleanId) {
        sess.user.role = 'member';
      }
    }
    persistActiveSessions();

    io.emit('rolesConfigUpdated', updatedRoles);
    io.emit('rolePermissionsUpdated', rolePermissions);
    broadcastAllRegisteredMembers();
    logMonitorEvent('role', `حذف الرتبة [${targetRole.name}] بواسطة ${admin.username}`, admin.username);
    socket.emit('systemAlert', `تم حذف الرتبة [${targetRole.name}] بنجاح 🗑️`);
    broadcastAllUsers();
    for (const r of chatRooms) {
      broadcastRoomUsers(r.id);
    }
  });

  socket.on('getRolePermissions', () => {
    socket.emit('rolesConfigUpdated', deps.getRolesConfig());
    socket.emit('rolePermissionsUpdated', rolePermissions);
  });

  socket.on('updateRolePermissions', ({ role, permissions }: { role: string; permissions: Partial<RolePermissions> }) => {
    const admin = findSocketUser(socket.id);
    if (!admin) {
      socket.emit('systemAlert', 'يجب تسجيل الدخول أولاً لتعديل الصلاحيات.');
      return;
    }

    const rolesConfig = deps.getRolesConfig();
    const cleanRole = typeof role === 'string' ? role.trim().toLowerCase() : '';
    if (!cleanRole || cleanRole === '__proto__' || cleanRole === 'constructor' || cleanRole === 'prototype') {
      socket.emit('systemAlert', 'اسم الرتبة غير صالح.');
      return;
    }
    const existingRoleEntry = rolesConfig.find((r) => r.id.toLowerCase() === cleanRole);
    const canonicalRoleKey = existingRoleEntry?.id || (rolePermissions[cleanRole] ? cleanRole : '');
    if (!canonicalRoleKey) {
      socket.emit('systemAlert', 'الرتبة المطلوبة غير موجودة.');
      return;
    }

    const actorLevel = getRoleLevel(admin.role);
    const targetRoleLevel = getRoleLevel(canonicalRoleKey);

    if (!isSupremeHassan(admin) && !hasPermission(admin.role, 'canManagePermissions') && !hasPermission(admin.role, 'canManageRoles')) {
      socket.emit('systemAlert', 'عفواً، ليست لديك صلاحية إدارة وتعديل جدول الصلاحيات.');
      return;
    }
    if (!isSupremeHassan(admin)) {
      if (canonicalRoleKey.toLowerCase() === admin.role.trim().toLowerCase()) {
        socket.emit('systemAlert', '🚫 حماية الرتب الصارمة: لا يمكنك إطلاقاً تعديل أو منح أو سحب صلاحيات رتبتك الحالية! يستطيع ذلك فقط من هو أعلى منك رتبة.');
        return;
      }
      if (targetRoleLevel >= actorLevel) {
        socket.emit(
          'systemAlert',
          `🚫 حماية الرتب الصارمة: لا تملك صلاحية تعديل صلاحيات رتبة مساوية لك أو أعلى منك في المستوى (مستواها: ${targetRoleLevel}، مستواك: ${actorLevel})! يستطيع ذلك فقط من هو أعلى منها رقماً.`
        );
        return;
      }
    }

    if (!rolePermissions[canonicalRoleKey]) {
      rolePermissions[canonicalRoleKey] = {
        canSendText: true,
        canSendMedia: true,
        canSendVoiceNotes: true,
        canTakeMic: true,
        canPostWall: true,
        canPrivateChat: true,
        canPrivateCall: true,
        canFilter: false,
        canDeleteMessage: false,
        canDeleteMessages: false,
        canPinMessage: false,
        canClearRoomChat: false,
        canLockRoom: false,
        canSetSlowMode: false,
        canChangeRoomSettings: false,
        canEditRoomBanner: false,
        canPullMic: false,
        canMuteVoice: false,
        canLockVoice: false,
        canStartLive: false,
        canWatchTogether: false,
        canPullWatchTogether: false,
        canMute: false,
        canMuteText: false,
        canKick: false,
        canBan: false,
        canUnban: false,
        canJail: false,
        canUnjail: false,
        canBroadcast: false,
        canManageShortcuts: false,
        canChangeGlobalTheme: false,
        canRevealNicks: false,
        canEditMemberData: false,
        canEditMemberProfile: false,
        canGhostLogin: false,
        canAccessControlPanel: false,
        canManageRoles: false,
        canManagePermissions: false,
        canChangeMemberPassword: false,
        canEditLikes: false,
        canEditPoints: false,
        canChangeRoles: false,
        canMoveUsers: false,
        canDeleteAvatar: false,
        canWarn: false,
        canDeleteAccounts: false,
        canDeleteAccount: false,
        canManageRooms: false,
        canCreateRooms: false,
        canDeleteWallPost: false,
        canAssignBanner: false,
        canAssignBadge: false,
        canManageRoyalEntry: false,
        canManageWaitingRoom: false,
        canUseAvatarFrame: false,
        canUseMemberBg: false,
        canManageMembershipCatalog: false
      };
    }

    const sanitizedPatch: Partial<RolePermissions> = {};
    if (permissions && typeof permissions === 'object') {
      for (const [k, v] of Object.entries(permissions)) {
        if (k !== '__proto__' && k !== 'constructor' && k !== 'prototype' && /^can[A-Z][a-zA-Z0-9]{1,40}$/.test(k) && typeof v === 'boolean') {
          sanitizedPatch[k] = v;
        }
      }
    }
    rolePermissions[canonicalRoleKey] = { ...rolePermissions[canonicalRoleKey], ...sanitizedPatch };
    saveRolePermissions();
    io.emit('rolePermissionsUpdated', rolePermissions);
    logMonitorEvent('role', `تعديل جدول صلاحيات رتبة [${canonicalRoleKey.toUpperCase()}] بواسطة ${admin.username}`, admin.username);
    socket.emit('systemAlert', `تم حفظ وتثبيت صلاحيات رتبة [${canonicalRoleKey}] بنجاح ✅`);
  });

  // Check Ghost Login Permission for login screen
  socket.on('checkGhostPermission', async ({ username }: { username: string }, callback?: (res: { allowed: boolean }) => void) => {
    const clean = sanitizeText(username || '').trim();
    if (!clean || clean.length < 2 || clean.length > 64 || !(await checkHttpRateLimitAsync('ghostCheck', clientIp, 6, 60_000))) {
      if (typeof callback === 'function') callback({ allowed: false });
      socket.emit('ghostPermissionResult', { username: clean || '', allowed: false });
      return;
    }
    const reg = getRegisteredMember(clean)?.member;
    let role = 'member';
    if (reg) {
      role = reg.role;
    }
    const allowed = Boolean(isSupremeHassan(role) || hasPermission(role, 'canGhostLogin'));
    if (typeof callback === 'function') callback({ allowed });
    socket.emit('ghostPermissionResult', { username: clean, allowed });
  });
}

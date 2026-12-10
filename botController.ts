/**
 * متحكم إدارة البوتات (botController.ts)
 * يدير صلاحيات الأدمن فقط، وأحداث Socket.IO الخاصة بإنشاء وتعديل وحذف البوتات والإعدادات والكلمات.
 */

import type { Server, Socket } from 'socket.io';
import type {
  BotEngineInstance,
  BotEngineUser,
  BotMonitorEventType,
  BotSettings,
  CreateBotPayload,
  UpdateBotPayload
} from './bot.ts';

export interface RegisterBotControllerOptions {
  io: Server;
  botEngine: BotEngineInstance;
  users: BotEngineUser[];
  findSocketUser?: (socketId: string) => BotEngineUser | undefined;
  logMonitorEvent?: (type: BotMonitorEventType, detail: string, actor: string, target?: string) => void;
  getRoleLevel?: (role: string) => number;
}

export interface BotControllerInstance {
  isBotAdminUser: (user: BotEngineUser | undefined | null) => boolean;
  attachSocketHandlers: (socket: Socket) => void;
  emitStateToAdmin: (socket: Socket) => void;
  broadcastStateToAdmins: () => void;
}

function getErrMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  if (err && typeof err === 'object' && 'message' in err && typeof (err as { message?: unknown }).message === 'string') {
    return (err as { message: string }).message;
  }
  return fallback;
}

export function registerBotController({
  io,
  botEngine,
  users,
  findSocketUser,
  logMonitorEvent,
  getRoleLevel
}: RegisterBotControllerOptions): BotControllerInstance {
  const resolveSocketUser =
    typeof findSocketUser === 'function'
      ? findSocketUser
      : (socketId: string) => users.find((item) => item.id === socketId);

  function isBotAdminUser(user: BotEngineUser | undefined | null): boolean {
    if (!user) return false;
    const role = String(user.role || '').trim().toLowerCase();
    if (role === 'hassan' || role === 'admin') return true;
    if (typeof getRoleLevel === 'function') {
      return getRoleLevel(role) >= getRoleLevel('admin');
    }
    return false;
  }

  function broadcastStateToAdmins(): void {
    const state = botEngine.getPublicState();
    for (const [socketId, s] of io.sockets.sockets.entries()) {
      const u = resolveSocketUser(socketId);
      if (isBotAdminUser(u)) {
        s.emit('botsAdminStateUpdated', state);
      }
    }
  }

  botEngine.onStateChanged(() => {
    broadcastStateToAdmins();
  });

  function emitStateToAdmin(socket: Socket): void {
    const actor = resolveSocketUser(socket.id);
    if (isBotAdminUser(actor)) {
      socket.emit('botsAdminStateUpdated', botEngine.getPublicState());
    }
  }

  function attachSocketHandlers(socket: Socket): void {
    function requireAdmin(): BotEngineUser | null {
      const actor = resolveSocketUser(socket.id);
      if (!isBotAdminUser(actor)) {
        socket.emit('botActionResult', { success: false, message: 'قسم إدارة البوتات متاح للأدمن فقط.' });
        return null;
      }
      return actor ?? null;
    }

    socket.on('getBotsAdminState', () => {
      const actor = requireAdmin();
      if (!actor) return;
      socket.emit('botsAdminStateUpdated', botEngine.getPublicState());
    });

    socket.on('updateBotSettings', (partial: unknown) => {
      const actor = requireAdmin();
      if (!actor) return;
      try {
        botEngine.updateSettings((partial && typeof partial === 'object' ? partial : {}) as Partial<BotSettings>);
        if (logMonitorEvent) {
          logMonitorEvent('security', `تحديث إعدادات البوتات بواسطة ${actor.username}`, actor.username);
        }
        socket.emit('botActionResult', { success: true, message: 'تم حفظ إعدادات البوتات بنجاح 🤖' });
      } catch (err) {
        socket.emit('botActionResult', { success: false, message: getErrMessage(err, 'تعذر تحديث الإعدادات.') });
      }
    });

    socket.on('createBot', (payload: unknown) => {
      const actor = requireAdmin();
      if (!actor) return;
      try {
        const created = botEngine.createBot((payload && typeof payload === 'object' ? payload : {}) as CreateBotPayload);
        if (logMonitorEvent) {
          logMonitorEvent(
            'role',
            `إنشاء البوت [${created.username}] بواسطة ${actor.username}`,
            actor.username,
            created.username
          );
        }
        socket.emit('botActionResult', {
          success: true,
          action: 'create',
          message: `تم إنشاء البوت [${created.username}] وتشغيله بنجاح 🤖`,
          bot: created
        });
      } catch (err) {
        socket.emit('botActionResult', {
          success: false,
          action: 'create',
          message: getErrMessage(err, 'تعذر إنشاء البوت.')
        });
      }
    });

    socket.on('updateBot', (payload: unknown) => {
      const actor = requireAdmin();
      if (!actor) return;
      try {
        const obj = (payload && typeof payload === 'object' ? payload : {}) as { id?: unknown; data?: unknown };
        const id = typeof obj.id === 'string' ? obj.id : '';
        const data = (obj.data && typeof obj.data === 'object' ? obj.data : {}) as UpdateBotPayload;
        const updated = botEngine.updateBot(id, data);
        if (logMonitorEvent) {
          logMonitorEvent(
            'role',
            `تعديل البوت [${updated.username}] بواسطة ${actor.username}`,
            actor.username,
            updated.username
          );
        }
        socket.emit('botActionResult', {
          success: true,
          action: 'update',
          message: `تم تحديث البوت [${updated.username}] فوراً ✅`,
          bot: updated
        });
      } catch (err) {
        socket.emit('botActionResult', {
          success: false,
          action: 'update',
          message: getErrMessage(err, 'تعذر تعديل البوت.')
        });
      }
    });

    socket.on('deleteBot', (payload: unknown) => {
      const actor = requireAdmin();
      if (!actor) return;
      try {
        const obj = (payload && typeof payload === 'object' ? payload : {}) as { id?: unknown };
        const id = typeof obj.id === 'string' ? obj.id : '';
        const removed = botEngine.deleteBot(id);
        if (logMonitorEvent) {
          logMonitorEvent(
            'role',
            `حذف البوت [${removed.username}] بواسطة ${actor.username}`,
            actor.username,
            removed.username
          );
        }
        socket.emit('botActionResult', {
          success: true,
          action: 'delete',
          message: `تم حذف البوت [${removed.username}] نهائياً 🗑️`
        });
      } catch (err) {
        socket.emit('botActionResult', {
          success: false,
          action: 'delete',
          message: getErrMessage(err, 'تعذر حذف البوت.')
        });
      }
    });

    socket.on('toggleBotEnabled', (payload: unknown) => {
      const actor = requireAdmin();
      if (!actor) return;
      try {
        const obj = (payload && typeof payload === 'object' ? payload : {}) as { id?: unknown; enabled?: unknown };
        const id = typeof obj.id === 'string' ? obj.id : '';
        const enabled = typeof obj.enabled === 'boolean' ? obj.enabled : undefined;
        const updated = botEngine.toggleBotEnabled(id, enabled);
        socket.emit('botActionResult', {
          success: true,
          action: 'toggle',
          message: updated.enabled ? `تم تشغيل البوت [${updated.username}] 🟢` : `تم إيقاف البوت [${updated.username}] ⚪`
        });
      } catch (err) {
        socket.emit('botActionResult', {
          success: false,
          action: 'toggle',
          message: getErrMessage(err, 'تعذر تغيير حالة البوت.')
        });
      }
    });

    socket.on('addBotReply', (payload: unknown) => {
      const actor = requireAdmin();
      if (!actor) return;
      try {
        const obj = (payload && typeof payload === 'object' ? payload : {}) as { keyword?: unknown; reply?: unknown };
        const item = botEngine.addBotReply(
          typeof obj.keyword === 'string' ? obj.keyword : '',
          typeof obj.reply === 'string' ? obj.reply : ''
        );
        socket.emit('botActionResult', {
          success: true,
          action: 'addReply',
          message: `تمت إضافة كلمة [${item.keyword}] للبوت ✅`,
          item
        });
      } catch (err) {
        socket.emit('botActionResult', {
          success: false,
          action: 'addReply',
          message: getErrMessage(err, 'تعذر إضافة الكلمة.')
        });
      }
    });

    socket.on('updateBotReply', (payload: unknown) => {
      const actor = requireAdmin();
      if (!actor) return;
      try {
        const obj = (payload && typeof payload === 'object' ? payload : {}) as {
          id?: unknown;
          keyword?: unknown;
          reply?: unknown;
        };
        const item = botEngine.updateBotReply(
          typeof obj.id === 'string' ? obj.id : '',
          typeof obj.keyword === 'string' ? obj.keyword : '',
          typeof obj.reply === 'string' ? obj.reply : ''
        );
        socket.emit('botActionResult', {
          success: true,
          action: 'updateReply',
          message: `تم تعديل رد كلمة [${item.keyword}] ✅`,
          item
        });
      } catch (err) {
        socket.emit('botActionResult', {
          success: false,
          action: 'updateReply',
          message: getErrMessage(err, 'تعذر تعديل الكلمة.')
        });
      }
    });

    socket.on('deleteBotReply', (payload: unknown) => {
      const actor = requireAdmin();
      if (!actor) return;
      try {
        const obj = (payload && typeof payload === 'object' ? payload : {}) as { id?: unknown };
        const removed = botEngine.deleteBotReply(typeof obj.id === 'string' ? obj.id : '');
        socket.emit('botActionResult', {
          success: true,
          action: 'deleteReply',
          message: `تم حذف كلمة [${removed.keyword}] 🗑️`
        });
      } catch (err) {
        socket.emit('botActionResult', {
          success: false,
          action: 'deleteReply',
          message: getErrMessage(err, 'تعذر حذف الكلمة.')
        });
      }
    });
  }

  return {
    isBotAdminUser,
    attachSocketHandlers,
    emitStateToAdmin,
    broadcastStateToAdmins
  };
}

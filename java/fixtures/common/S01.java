/* Minimal instrumented PendingIntentRecord slice for the CapBind scripted evaluation.
 * This file is one of the four source views (S01) given to the analyzers. */
class PendingIntentRecord {
    public static final int CANCEL_REASON_ONE_SHOT_SENT = 1 << 6;

    final Key key;
    final PendingIntentController controller;
    final long uid;
    boolean canceled;
    int lastChanges;
    String lastMergedAction;
    int lastFlagsRead;

    static final class Key {
        final int flags;
        final Intent requestIntent;
        final String requestResolvedType;
        Key(int _f, Intent _ri, String _rt) {
            flags = _f;
            requestIntent = _ri;
            requestResolvedType = _rt;
        }
    }

    PendingIntentRecord(PendingIntentController c, Key _k, int _uid) {
        key = _k;
        controller = c;
        uid = _uid;
    }

    private void recordP1Flags(String event, long execId, int callingUid,
            int maskA, int maskB, int valueA, int valueB, int pflags) {
    }

    public int sendInner(IApplicationThread caller, int code, Intent intent,
            String resolvedType, int flagsMask, int flagsValues, Bundle options) {
        final int callingUid = 10116;
        final int callingPid = 3000;
        final long capBindExecId = CapBindAudit.beginSend(key.flags, callingUid, callingPid);
        Intent finalIntent = null;
        synchronized (controller.mLock) {
            if (canceled) {
                return ActivityManager.START_CANCELED;
            }
            finalIntent = key.requestIntent != null ? new Intent(key.requestIntent) : new Intent();
            final boolean immutable = (key.flags & PendingIntent.FLAG_IMMUTABLE) != 0;
            if (!immutable) {
                if (intent != null) {
                    int changes = finalIntent.fillIn(intent, key.flags);
                    lastChanges = changes;
                    lastMergedAction = finalIntent.mAction;
                    lastFlagsRead = finalIntent.lastFlagsRead;
                } else {
                    resolvedType = key.requestResolvedType;
                }
            } else {
                resolvedType = key.requestResolvedType;
                if (capBindExecId != 0) {
                    recordP1Flags("FLAG_SKIP_POST", capBindExecId, callingUid,
                            flagsMask, flagsValues, flagsMask, flagsValues,
                            finalIntent.getFlags());
                }
            }
            final ActivityOptions opts = ActivityOptions.fromBundle(options);
            if (opts != null) {
                int ignored = opts.mode;
            }
            return 0;
        }
    }
}

class PendingIntent {
    public static final int FLAG_ONE_SHOT = 1 << 30;
    public static final int FLAG_NO_CREATE = 1 << 28;
    public static final int FLAG_CANCEL_CURRENT = 1 << 29;
    public static final int FLAG_UPDATE_CURRENT = 1 << 31;
    public static final int FLAG_IMMUTABLE = 1 << 26;
}

class ActivityManager {
    public static final int START_CANCELED = -96;
}

interface IApplicationThread {
}

class Bundle {
}

class ActivityOptions {
    int mode;
    static ActivityOptions fromBundle(Bundle options) {
        if (options == null) {
            return null;
        }
        return new ActivityOptions();
    }
}

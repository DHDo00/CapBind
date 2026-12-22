/* Minimal PendingIntentController slice (source view S03). */
class PendingIntentController {
    public final Object mLock = new Object();

    public PendingIntentRecord getIntentSender(int flags, String packageName) {
        flags &= ~(PendingIntent.FLAG_NO_CREATE | PendingIntent.FLAG_CANCEL_CURRENT
                | PendingIntent.FLAG_UPDATE_CURRENT);
        return null;
    }

    public void cancelIntentSender(PendingIntentRecord rec, boolean cleanUp, int reason) {
    }
}

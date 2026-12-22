/* Minimal CapBindAudit slice (source view S04). */
class CapBindAudit {
    private static long counter = 0;

    public static long beginSend(int keyFlags, int callingUid, int callingPid) {
        long id = ++counter;
        return id;
    }
}

/* Minimal Intent slice for the action-update query (source view S02, U arm pair).
 * f is genuinely evaluated into flagsRead; the second conjunct is neutralized by
 * the fixed runtime condition (other.mAction == mAction) in this comparison. */
class Intent {
    public String mAction;
    public String mData;
    public String mIdentifier;
    public int lastFlagsRead;

    public Intent() {
    }

    public Intent(Intent o) {
        this.mAction = o.mAction;
        this.mData = o.mData;
        this.mIdentifier = o.mIdentifier;
    }

    public Intent(String action) {
        this.mAction = action;
    }

    public static final int FILL_IN_ACTION = 1 << 0;

    public int fillIn(Intent other, int flags) {
        int changes = 0;
        boolean mayHaveCopiedUris = false;
        int flagsRead = flags & FILL_IN_ACTION;
        if (flagsRead != 0 && other.mAction != mAction) {
            mAction = other.mAction;
            changes |= FILL_IN_ACTION;
        }
        lastFlagsRead = flagsRead;
        return changes;
    }

    public int getFlags() {
        return 0;
    }
}

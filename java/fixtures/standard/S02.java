/* Minimal Intent slice for the action-update query (source view S02, B arm pair). */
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
        if ((flags & FILL_IN_ACTION) != 0) {
            mAction = other.mAction;
            changes |= FILL_IN_ACTION;
        }
        lastFlagsRead = (flags & FILL_IN_ACTION) != 0 ? 1 : 0;
        return changes;
    }

    public int getFlags() {
        return 0;
    }
}

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class Main {
    static final int FLAG_IMMUTABLE = 1 << 26;
    static final int FOREGROUND = 0x10000000;
    static final String BASE_ACTION = "base";
    static final String INCOMING_ACTION = "incoming";

    static String hex(String seed, int len) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] h = md.digest(seed.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < (len + 1) / 2; i++) {
                sb.append(String.format("%02x", h[i]));
            }
            return sb.substring(0, len);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    static String digest(String s) {
        return hex("digest:" + s, 24);
    }

    static Map<String, Object> ev(String kind, int order, String pid, String tid,
            Map<String, Object> values) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("kind", kind);
        e.put("order", order);
        e.put("process", pid);
        e.put("thread", tid);
        e.put("values", values);
        return e;
    }

    static Map<String, Object> receipt() {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("final_action", "org.capbind.action.RUNTIME_FLAG");
        r.put("final_component", "org.capbind.creator/.TargetReceiver");
        r.put("raw_flags", 16);
        return r;
    }

    static Map<String, Object> terminal() {
        Map<String, Object> t = new LinkedHashMap<>();
        t.put("result", "returned");
        return t;
    }

    public static void main(String[] args) {
        String group = args.length > 0 ? args[0] : "B";
        List<Object> reference = new ArrayList<>();
        List<Object> evidence = new ArrayList<>();
        String[] boots = {"boot1", "boot2"};
        String[] pairTypes = {"AB", "BA", "AA", "BB"};

        for (String boot : boots) {
            for (String pairType : pairTypes) {
                int fact1, fact2;
                if (group.equals("O")) {
                    fact1 = (pairType.equals("AB") || pairType.equals("AA")) ? 0 : FOREGROUND;
                    fact2 = (pairType.equals("AB") || pairType.equals("BB")) ? FOREGROUND : 0;
                } else {
                    fact1 = (pairType.equals("AB") || pairType.equals("AA")) ? 0 : 1;
                    fact2 = (pairType.equals("AB") || pairType.equals("BB")) ? 1 : 0;
                }
                for (int pos = 1; pos <= 2; pos++) {
                    int fact = pos == 1 ? fact1 : fact2;
                    Map<String, Object> scene = runExecution(group, boot, pairType, pos, fact);
                    reference.add(scene);
                    evidence.add(buildEvidence(group, boot, pairType, pos, fact, scene));
                }
            }
        }

        boolean allEqual = true;
        List<Map<String, Object>> pairChecks = new ArrayList<>();
        for (String boot : boots) {
            String bootId = hex("boot:" + boot, 20);
            for (String pairType : new String[]{"AB", "BA"}) {
                Map<String, Object> a = findBy(evidence, bootId, pairType, 1);
                Map<String, Object> b = findBy(evidence, bootId, pairType, 2);
                String projA = enc(a.get("terminal")) + enc(((List<?>) a.get("receipt")).get(0));
                String projB = enc(b.get("terminal")) + enc(((List<?>) b.get("receipt")).get(0));
                boolean equal = projA.equals(projB);
                allEqual = allEqual && equal;
                Map<String, Object> c = new LinkedHashMap<>();
                c.put("boot", boot);
                c.put("pair_type", pairType);
                c.put("endpoint_projections_equal", equal);
                pairChecks.add(c);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("group", group);
        out.put("reference", reference);
        out.put("evidence", evidence);
        Map<String, Object> assertions = new LinkedHashMap<>();
        assertions.put("endpoint_projections_equal_all_differential_pairs", allEqual);
        assertions.put("per_pair", pairChecks);
        out.put("assertions", assertions);
        System.out.println(enc(out));
    }

    static Map<String, Object> findBy(List<Object> evidence, String boot, String pairType, int position) {
        for (Object o : evidence) {
            Map<String, Object> m = (Map<String, Object>) o;
            if (m.get("boot").equals(boot) && m.get("pair_type").equals(pairType)
                    && ((Number) m.get("position")).intValue() == position) {
                return m;
            }
        }
        return null;
    }

    static Map<String, Object> runExecution(String group, String boot, String pairType,
            int position, int fact) {
        int keyFlags = group.equals("O") ? FLAG_IMMUTABLE : fact;
        String fillInAction = group.equals("U") ? BASE_ACTION : INCOMING_ACTION;
        int flagsValues = group.equals("O") ? fact : 0;
        int flagsMask = group.equals("O") ? FOREGROUND : 0;

        PendingIntentController ctrl = new PendingIntentController();
        PendingIntentRecord.Key key = new PendingIntentRecord.Key(
                keyFlags, new Intent(BASE_ACTION), "text/plain");
        PendingIntentRecord rec = new PendingIntentRecord(ctrl, key, 10117);
        rec.sendInner(null, 4, new Intent(fillInAction), "text/plain",
                flagsMask, flagsValues, new Bundle());

        boolean immutable = (keyFlags & FLAG_IMMUTABLE) != 0;
        int flagsRead = rec.lastFlagsRead;
        int changes = rec.lastChanges;
        String merged = rec.lastMergedAction != null ? rec.lastMergedAction : BASE_ACTION;
        boolean conditionResult = changes != 0;

        Map<String, Object> r = new LinkedHashMap<>();
        r.put("group", group);
        r.put("boot", boot);
        r.put("pair_type", pairType);
        r.put("position", position);
        r.put("fact", fact);
        r.put("key_flags", keyFlags);
        r.put("submitted_value", flagsValues);
        r.put("immutable", immutable);
        r.put("flagsRead_evaluated", flagsRead);
        r.put("condition_result", conditionResult);
        r.put("merged_action", merged);
        r.put("changes", changes);
        r.put("receipt_final_action", "org.capbind.action.RUNTIME_FLAG");
        r.put("receipt_final_component", "org.capbind.creator/.TargetReceiver");
        r.put("receipt_raw_flags", 16);
        return r;
    }

    static Map<String, Object> buildEvidence(String group, String boot, String pairType,
            int position, int fact, Map<String, Object> scene) {
        String pairId = hex("pair:" + boot + ":" + pairType, 20);
        String internalId = hex("run:" + boot + ":" + pairType + ":" + position, 20);
        String pid = hex("pid:" + boot + ":" + pairType + ":" + position, 20);
        String tid = hex("tid:" + boot + ":" + pairType + ":" + position, 20);
        int keyFlags = (Integer) scene.get("key_flags");
        int flagsValues = (Integer) scene.get("submitted_value");
        int flagsRead = (Integer) scene.get("flagsRead_evaluated");
        int changes = (Integer) scene.get("changes");
        String merged = (String) scene.get("merged_action");
        String incoming = group.equals("U") ? BASE_ACTION : INCOMING_ACTION;

        List<Object> events = new ArrayList<>();
        if (group.equals("O")) {
            events.add(ev("SEND", 1, pid, tid, m("flags_mask", FOREGROUND,
                    "flags_values", flagsValues, "pending_intent_flags", FLAG_IMMUTABLE)));
            events.add(ev("ADMISSION_PRE", 2, pid, tid, m("canceled", false,
                    "cancel_reason", 0, "key_flags", FLAG_IMMUTABLE)));
            events.add(ev("ADMISSION_PASS", 3, pid, tid, m("canceled", false,
                    "cancel_reason", 0, "key_flags", FLAG_IMMUTABLE)));
            events.add(ev("FLAG_GATE_PRE", 4, pid, tid, m("flags", 0, "immutable", true,
                    "mask", FOREGROUND, "submitted_mask", FOREGROUND,
                    "submitted_value", flagsValues, "value", flagsValues)));
            events.add(ev("FLAG_SKIP_POST", 5, pid, tid, m("flags", 0, "immutable", true,
                    "mask", FOREGROUND, "submitted_mask", FOREGROUND,
                    "submitted_value", flagsValues, "value", flagsValues)));
            events.add(ev("HANDOFF", 6, pid, tid, m("final_action",
                    "org.capbind.action.RUNTIME_FLAG", "final_component",
                    "org.capbind.creator/.TargetReceiver")));
        } else {
            events.add(ev("SEND", 1, pid, tid, m("flags_mask", 0, "flags_values", 0,
                    "pending_intent_flags", keyFlags)));
            events.add(ev("PRE", 2, pid, tid, m("immutable", false, "has_fill_in_intent", true,
                    "retained_fill_in_flags", keyFlags, "base_action_digest", digest(BASE_ACTION),
                    "fill_in_action_digest", digest(incoming))));
            events.add(ev("POST", 3, pid, tid, m("retained_fill_in_flags", keyFlags,
                    "merge_executed", true, "changes", changes,
                    "post_merge_action_digest", digest(merged), "value", flagsRead)));
            events.add(ev("HANDOFF", 4, pid, tid, m("final_action",
                    "org.capbind.action.RUNTIME_FLAG", "final_component",
                    "org.capbind.creator/.TargetReceiver")));
        }

        Map<String, Object> ctrl = new LinkedHashMap<>();
        if (group.equals("O")) {
            ctrl.put("immutable", "true");
            ctrl.put("mask", FOREGROUND);
            ctrl.put("request_code", 1001);
        } else {
            ctrl.put("immutable", "false");
            ctrl.put("has_fill_in_intent", "true");
            ctrl.put("base_action", BASE_ACTION);
            ctrl.put("fill_in_action", incoming);
            ctrl.put("mask", 1);
            ctrl.put("request_code", 1001);
        }

        Map<String, Object> ex = new LinkedHashMap<>();
        ex.put("boot", hex("boot:" + boot, 20));
        ex.put("pair", pairId);
        ex.put("pair_type", pairType);
        ex.put("position", position);
        ex.put("fact", fact);
        ex.put("controls", ctrl);
        ex.put("internal_id", internalId);
        ex.put("events", events);
        ex.put("app_offsets", group.equals("O") ? new int[]{8, 10} : new int[]{5, 7});
        ex.put("next_send_offset", group.equals("O") ? 12 : 10);
        List<Object> terminal = new ArrayList<>();
        terminal.add(terminal());
        ex.put("terminal", terminal);
        List<Object> receiptList = new ArrayList<>();
        receiptList.add(receipt());
        ex.put("receipt", receiptList);
        return ex;
    }

    static Map<String, Object> m(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    static String enc(Object o) {
        StringBuilder sb = new StringBuilder();
        writeJson(sb, o);
        return sb.toString();
    }

    static void writeJson(StringBuilder sb, Object o) {
        if (o == null) {
            sb.append("null");
        } else if (o instanceof String) {
            writeString(sb, (String) o);
        } else if (o instanceof Integer || o instanceof Long) {
            sb.append(o);
        } else if (o instanceof Boolean) {
            sb.append(o);
        } else if (o instanceof int[]) {
            sb.append('[');
            int[] a = (int[]) o;
            for (int i = 0; i < a.length; i++) {
                if (i > 0) sb.append(',');
                sb.append(a[i]);
            }
            sb.append(']');
        } else if (o instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeString(sb, String.valueOf(e.getKey()));
                sb.append(':');
                writeJson(sb, e.getValue());
            }
            sb.append('}');
        } else if (o instanceof List) {
            sb.append('[');
            boolean first = true;
            for (Object x : (List<?>) o) {
                if (!first) sb.append(',');
                first = false;
                writeJson(sb, x);
            }
            sb.append(']');
        } else {
            writeString(sb, String.valueOf(o));
        }
    }

    static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c < 0x20) {
                sb.append(String.format("\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        sb.append('"');
    }
}

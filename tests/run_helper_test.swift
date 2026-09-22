// Exercises run() from WireGuardMenu.swift (spliced in by test.sh) without
// AppKit. Each case prints PASS/FAIL; a non-zero exit means a failure.
import Foundation

enum Env { static let brewPrefix = "/opt/homebrew" }

var failures = 0
func check(_ ok: Bool, _ name: String, _ detail: String = "") {
    print((ok ? "PASS" : "FAIL") + "  \(name)" + (detail.isEmpty ? "" : "  (\(detail))"))
    if !ok { failures += 1 }
}
func threadCount() -> Int {
    var count: mach_msg_type_number_t = 0
    var list: thread_act_array_t?
    guard task_threads(mach_task_self_, &list, &count) == KERN_SUCCESS else { return -1 }
    return Int(count)
}
func elapsed(_ f: () -> Void) -> TimeInterval {
    let t = Date(); f(); return Date().timeIntervalSince(t)
}

// 1. Normal command: status, stdout and stderr captured.
let r1 = run("/bin/sh", ["-c", "echo out; echo err 1>&2; exit 3"])
check(r1.status == 3 && r1.out == "out\n" && r1.err == "err\n" && !r1.indeterminate,
      "captures status/stdout/stderr", "status=\(r1.status) out=\(r1.out.debugDescription) err=\(r1.err.debugDescription)")

// 2. Timeout returns promptly with an indeterminate status, not a hang.
var r2 = CmdResult(status: 0, out: "", err: "")
let t2 = elapsed { r2 = run("/bin/sleep", ["30"], timeout: 1) }
check(r2.status == -2 && r2.indeterminate && t2 < 3, "timeout is bounded and indeterminate", "took \(String(format: "%.1f", t2))s")

// 3. A grandchild that keeps the pipes open (wg-quick's route monitor pattern)
//    must not block the result past the EOF grace period.
var r3 = CmdResult(status: 0, out: "", err: "")
let t3 = elapsed { r3 = run("/bin/sh", ["-c", "sleep 20 & echo started"]) }
check(r3.status == 0 && r3.out == "started\n" && t3 < 5, "lingering grandchild does not block", "took \(String(format: "%.1f", t3))s")

// 4. Many sequential runs, including timeouts, leak no threads: the regression
//    that made every command 'time out' after a few days of uptime.
let before = threadCount()
for i in 0..<60 {
    if i % 10 == 9 { _ = run("/bin/sleep", ["5"], timeout: 0.2) } else { _ = run("/usr/bin/true", []) }
}
Thread.sleep(forTimeInterval: 1)
let after = threadCount()
check(after - before <= 4, "no thread leak across 60 runs (6 timeouts)", "threads before=\(before) after=\(after)")

// 5. Launch failure is indeterminate, not a permission verdict.
let r5 = run("/nonexistent/binary", [])
check(r5.status == -1 && r5.indeterminate, "launch failure is indeterminate")

exit(failures == 0 ? 0 : 1)

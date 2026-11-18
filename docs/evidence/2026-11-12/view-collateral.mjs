const labels = {
  selecting: "Waiting for the delayed audit draw",
  clear: "Not audited",
  dropped: "Selected, no audit slot",
  noCommittee: "Selected, no committee yet",
  voting: "Committee voting",
  provisional: "Provisional verdict",
  challenged: "Verdict under challenge",
  finalPass: "Audit passed (final)",
  finalFail: "Audit failed (final)",
  undecided: "Undecidable, no penalty",
  missed: "Worker stayed silent",
};
export const title = "Collateral of one FL commitment (spec 52 + collateral)";
export const state = (v) => {
  let base = labels[v.phase];
  const tag = v.coll === "locked" ? "" : v.coll === "released" ? " [collateral back]" : " [collateral forfeited]";
  if (v.phase === "voting") base += v.digest ? ", reveal published" : ", no reveal yet";
  if (v.phase === "provisional") base += v.disputed === "pass" ? ": pass" : ": fail";
  if (v.phase === "provisional" && !v.windowOpen) base += ", window over";
  if (["clear","dropped","finalPass","finalFail","undecided","missed"].includes(v.phase) && v.settled)
    base += v.paid ? ", paid" : ", reward withheld";
  return base + tag;
};
export const group = (v) => {
  if (["clear","finalPass"].includes(v.phase)) return "good";
  if (["finalFail","missed"].includes(v.phase)) return "bad";
  if (v.phase === "undecided" || v.phase === "dropped") return "neutral";
  return "pending";
};
export const colors = { good: "teal", bad: "pink", neutral: "tan", pending: "yellow" };
export const step = (a, from, to) => {
  if (a.startsWith("CloseWithVerdict")) return to.disputed === "pass" ? "2/3 vote pass" : "2/3 vote fail";
  if (a.startsWith("ChallengeDecides")) return to.phase === "finalPass" ? "the larger committee rules pass" : "the larger committee rules fail";
  switch (a) {
    case "NotSelected": return "the draw skips it";
    case "SelectedNoSlot": return "selected, but no audit slot";
    case "SelectedWithCommittee": return from.phase === "noCommittee" ? "someone retries the committee draw" : "the draw selects it";
    case "SelectedNoCommittee": return "selected, but too few verifiers";
    case "WorkerPublishesReveal": return "the worker publishes its reveal";
    case "CloseNoDigest": return "the vote closes [no reveal on chain]";
    case "CloseNoQuorum": return "the vote closes without a 2/3 quorum";
    case "ClosePass": return "2/3 vote pass";
    case "CloseFail": return "2/3 vote fail";
    case "WindowExpires": return "600 blocks pass unchallenged";
    case "Prune": return "someone prunes the verdict";
    case "Challenge": return "a verifier challenges";
    case "ChallengeDecides": return to.phase === "finalPass" ? "the larger committee rules pass" : "the larger committee rules fail";
    case "ChallengeUndecided": return to.phase === "provisional" ? "the challenge ends without quorum [attempts left]" : "the challenge ends without quorum [last attempt]";
    case "Settle": return "the epoch settles";
    case "Done": return null;
  }
  return a;
};

import tempfile
from omega.persistent_build_worker import DurableQueue, SignedTaskVerifier, Task

def test_dedupe_lease_checkpoint_and_finish():
    with tempfile.TemporaryDirectory() as d:
        q=DurableQueue(f"{d}/worker.db","w1",lease_seconds=1)
        v=SignedTaskVerifier(b"secret")
        payload={"scope":"test"}
        sig=v.sign("self_check",payload)
        assert q.submit(Task("t1","self_check",payload,sig)) == q.submit(Task("t2","self_check",payload,sig))
        row=q.claim(); assert row["status"]=="RUNNING"
        q.checkpoint(row["id"],{"step":1})
        q.finish(row["id"],"SUCCEEDED",{"ok":True})
        assert q.metrics()["SUCCEEDED"]==1

def test_invalid_signature_is_rejected():
    v=SignedTaskVerifier(b"secret")
    assert not v.verify(Task("t1","self_check",{}, "bad"))

from __future__ import annotations
import hashlib
import pytest
from omega.repair_stager import CodeRepairStager, RepairRejected

def test_stage_valid_patch_with_base_digest_and_manifest(tmp_path):
    root=tmp_path/"workspace"
    target=root/"omega/tools/example.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\n")
    before=hashlib.sha256(target.read_bytes()).hexdigest()
    result=CodeRepairStager(root).stage({"files":{"omega/tools/example.py":{
        "expected_sha256":before,"content":"VALUE = 2\n"}}})
    assert target.read_text()=="VALUE = 2\n"
    assert result["status"]=="STAGED_NOT_DEPLOYED"
    assert (root/".repair-backups"/result["repair_id"]/"omega/tools/example.py").read_text()=="VALUE = 1\n"

def test_reject_base_digest_mismatch(tmp_path):
    stager=CodeRepairStager(tmp_path)
    target=tmp_path/"omega/tools/existing.py"
    target.parent.mkdir(parents=True)
    target.write_text("x=1\\n")
    with pytest.raises(RepairRejected,match="BASE_DIGEST_MISMATCH"):
        stager.stage({"files":{"omega/tools/existing.py":{"expected_sha256":"0"*64,"content":"x=2\\n"}}})

def test_reject_paths_outside_scope_and_traversal(tmp_path):
    stager=CodeRepairStager(tmp_path)
    for path in ("../../etc/evil.py","omega/operator_identity.py","deploy/evil.py"):
        with pytest.raises(RepairRejected):
            stager.stage({"files":{path:{"expected_sha256":"","content":"x=1\n"}}})

def test_reject_syntax_errors_before_writing(tmp_path):
    stager=CodeRepairStager(tmp_path)
    with pytest.raises(RepairRejected,match="SYNTAX_INVALID"):
        stager.stage({"files":{"omega/tools/bad.py":{"expected_sha256":"","content":"def broken(:\n"}}})
    assert not (tmp_path/"omega/tools/bad.py").exists()

def test_reject_symlink_escape(tmp_path):
    outside=tmp_path/"outside"
    outside.mkdir()
    root=tmp_path/"workspace"
    root.mkdir()
    (root/"omega").symlink_to(outside,target_is_directory=True)
    with pytest.raises(RepairRejected):
        CodeRepairStager(root).stage({"files":{"omega/tools/evil.py":{"expected_sha256":"","content":"x=1\n"}}})

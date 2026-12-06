"""S3 raw source: upload -> download round trip with a fake S3 client."""

import json
from itertools import islice
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config as C          # noqa: E402
import sources as S         # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import upload_raw as U      # noqa: E402

pytestmark = pytest.mark.skipif(not C.BASELINE.exists(),
                                reason="reference data not present")


class FakeS3:
    """Just the four calls sources.py and upload_raw.py use."""

    def __init__(self):
        self.store: dict[tuple[str, str], bytes] = {}

    def upload_file(self, path, bucket, key):
        self.store[(bucket, key)] = Path(path).read_bytes()

    def put_object(self, Bucket, Key, Body, **_):
        self.store[(Bucket, Key)] = Body

    def download_file(self, bucket, key, path):
        if (bucket, key) not in self.store:
            raise FileNotFoundError(key)
        Path(path).write_bytes(self.store[(bucket, key)])


def test_split_s3():
    assert S.split_s3("s3://b/uav/raw") == ("b", "uav/raw/")
    assert S.split_s3("s3://b/") == ("b", "")
    with pytest.raises(ValueError):
        S.split_s3("/local/path")


def test_round_trip_is_byte_identical(tmp_path):
    fake = FakeS3()
    files = U.session_files()
    U.upload("s3://bkt/uav/raw/", files, client=fake)
    assert ("bkt", "uav/raw/manifest.json") in fake.store
    local = S.fetch_s3("s3://bkt/uav/raw/", [f.name for f in files],
                       cache=tmp_path, client=fake)
    for f in files:
        assert (local / f.name).read_bytes() == f.read_bytes()


def test_tampered_file_is_refused(tmp_path):
    fake = FakeS3()
    files = U.session_files()[:2]
    U.upload("s3://bkt/raw/", files, client=fake)
    key = ("bkt", "raw/" + files[0].name)
    fake.store[key] = fake.store[key] + b"1,2,3\n"
    with pytest.raises(ValueError, match="does not match"):
        S.fetch_s3("s3://bkt/raw/", [files[0].name], cache=tmp_path, client=fake)


def test_set_source_folder_gives_same_stream(tmp_path):
    """Reading the same CSVs from another folder changes nothing downstream."""
    import replay as R
    for f in U.session_files():
        shutil.copy(f, tmp_path / f.name)
    before = [m for _, m, _ in islice(R.replay_with_onset("Sybil"), 200)]
    saved = (C.SESSIONS_DIR, C.BASELINE, C.BASELINE_HELD_OUT, dict(C.ATTACK_SESSIONS))
    try:
        C.set_source(str(tmp_path))
        assert C.BASELINE.parent == tmp_path
        after = [m for _, m, _ in islice(R.replay_with_onset("Sybil"), 200)]
    finally:
        C.SESSIONS_DIR, C.BASELINE, C.BASELINE_HELD_OUT = saved[:3]
        C.ATTACK_SESSIONS.clear(); C.ATTACK_SESSIONS.update(saved[3])
    assert json.dumps(before, default=str) == json.dumps(after, default=str)

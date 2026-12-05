# Deploying the pipeline on AWS

How the cloud deployment used in the thesis is set up: one EC2 instance in
`eu-north-1` running the Redpanda broker (Kafka API) in Docker, the detector,
the responder and the Streamlit dashboard, with Parquet archived to S3
through an IAM instance role. No access keys are stored on the machine.

```
 your laptop ──ssh / browser:8501──►  EC2 (Ubuntu 24.04)
                                        ├─ docker: Redpanda + console
                                        ├─ produce.py ─► uav.telemetry
                                        ├─ detect.py --ml ─► uav.verdict
                                        ├─ respond.py ─► uav.action
                                        ├─ app.py (Streamlit, :8501)
                                        └─ sink.py ──IAM role──► S3 bucket (Parquet)
```

| Resource | Used in the thesis |
|---|---|
| Region | `eu-north-1` (Stockholm) |
| AMI | Ubuntu Server 24.04 LTS (x86_64) |
| Instance, demo and training | `m7i-flex.large` (2 vCPUs, 8 GB) |
| Instance, scaling runs | `c7i.2xlarge` (8 vCPUs, 16 GB) |
| Disk | 30 GB gp3 |
| IAM role | `uav-thesis-ec2-role` (S3 access to one bucket only) |
| Storage | one S3 bucket, private, SSE-S3 encryption |

Replace `<bucket>` below with your bucket name (bucket names are global,
for example `uav-thesis-archive-<something unique>`).

## 1. S3 bucket

Console: **S3 → Create bucket**

* Region `eu-north-1`
* *Block all public access*: on (the default)
* Default encryption: SSE-S3 (the default)
* Versioning: off is fine; the archive is reproducible from the replay

CLI equivalent:

```bash
aws s3api create-bucket --bucket <bucket> --region eu-north-1 \
    --create-bucket-configuration LocationConstraint=eu-north-1
aws s3api put-public-access-block --bucket <bucket> \
    --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

## 2. IAM role for the instance

Console: **IAM → Roles → Create role → AWS service → EC2**. Skip the managed
policies, name it `uav-thesis-ec2-role`, then **Add permissions → Create
inline policy → JSON**:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListTheArchiveBucket",
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::<bucket>"
    },
    {
      "Sid": "ReadWriteArchiveObjects",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::<bucket>/*"
    }
  ]
}
```

This is least privilege: the instance can touch only this bucket.
`s3:DeleteObject` is needed only by `tools/storage_check.py`, which clears
its own prefix before a run.

## 3. Security group

Inbound rules, each limited to **your own IP** (`My IP` in the console):

| Port | What |
|---|---|
| 22 | SSH |
| 8501 | Streamlit dashboard |
| 8080 | Redpanda console (optional) |

Do not open 19092 (the Kafka port): producer and consumers run on the
instance. If your home IP changes, update these rules, or SSH will time out.

## 4. Launch the instance

**EC2 → Launch instance**: Ubuntu 24.04, `m7i-flex.large`, 30 GB gp3, your
key pair, the security group above, and under *Advanced details → IAM
instance profile* choose `uav-thesis-ec2-role`. Keep *Metadata version* at
IMDSv2 only.

The public IP changes on every stop/start; copy the current one from the
console (or attach an Elastic IP).

```powershell
ssh -i $HOME\.ssh\uav-thesis.pem ubuntu@<public-ip>
```

## 5. Software

```bash
sudo apt-get update
sudo apt-get install -y git docker.io docker-compose-v2 python3.12-venv tmux
sudo snap install aws-cli --classic      # AWS CLI v2 (not in Ubuntu 24.04's apt)
sudo systemctl enable --now docker
sudo usermod -aG docker $USER && newgrp docker

git clone https://github.com/ashir-azeem-shahid/uav-trust-pipeline
cd uav-trust-pipeline
git clone https://github.com/MattFechack/Digital-Twin-framework-for-trust-evaluation-of-autonomous-drones bsc-reference

python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt          # pinned; Python 3.12
python -m pytest tests/ -q               # all tests should pass
python train_ml.py                       # models/ml.joblib + results_ml.json
```

Check the role is picked up (no keys configured, yet this works):

```bash
aws sts get-caller-identity              # shows assumed-role/uav-thesis-ec2-role/...
aws s3 ls s3://<bucket>/
```

## 6. Run it

```bash
docker compose up -d                     # Redpanda + console + topic init
bash tools/live_demo.sh                  # detector, responder, dashboard, replay
```

Open `http://<public-ip>:8501`, choose *Source: Live → New messages only →
Connect*, then press Enter in the terminal to start the replay.

Archive to S3, from a replay or from the live topic:

```bash
python sink.py --s3 s3://<bucket>/uav/ --from-replay all
python sink.py --s3 s3://<bucket>/uav/ --seconds 120      # live, while a replay runs
```

## 7. Storage evidence for the thesis

```bash
python tools/storage_check.py s3://<bucket>/uav-check/
```

It archives every recorded session to S3 through the detector, reads it back
and checks rows per session, that every rule alert is stored with its
attack type, and that reading one session touches only that partition. It
writes `results_storage.json` with the instance type (from the metadata
service), object count, bytes and read/write times. Commit that file.

Useful screenshots for the thesis: the bucket's `uav/session=.../` folders in
the S3 console, and `aws s3 ls --recursive --human-readable --summarize
s3://<bucket>/uav/`.

## 8. Cost and clean-up

* Stop the instance when you are not using it; a stopped instance costs only
  its disk. A `c7i.2xlarge` costs roughly four times an `m7i-flex.large` per
  hour, so switch back after the scaling runs (stop → *Actions → Instance
  settings → Change instance type* → start).
* The archive is a few MB; S3 cost is negligible.
* `docker compose down` deletes the broker's stored messages, which the
  experiments do not need.

# Final thesis results on AWS: one run

Everything the thesis still needs from the cloud, from the code as submitted,
in one script: `tools/aws_final_run.sh`. It takes about 45 minutes on a
`c7i.2xlarge` and costs well under 1 USD if the instance is stopped
afterwards. Nothing is installed on your own computer: you work in the
browser (EC2 console and its terminal).

The detection results come from the **live pipeline**: `produce.py` streams
every recorded flight into Kafka (Redpanda) with no attack named, and the
pipeline (data contract, data quality, rules, ML, SPRT trust states) finds
out by itself, while the detector and the responder run on the same topics
and `sink.py` archives everything to S3. The scores are then read back from
that S3 archive.

## What it produces, and what each file proves

| File | Proves |
|---|---|
| `results_live.json` | Live Kafka run, all 5 flights, twice (clean, and with 5% benign faults): attacked drones isolated, attack type named correctly, honest drones falsely isolated, isolation delays, truth x final-state table, drone-level precision / recall / F1, with 95% intervals. Plus the storage read-back from S3: objects, bytes, rows per session, every rule alert stored with its attack type, one-session read time versus all sessions (partition pruning). |
| `docs/aws_final/reports/` | The one-page session report of every live flight, built from the S3 archive alone. |
| `results_scaling_consumers.json` | Throughput through Kafka grows with consumers (1, 2, 4), 5 repetitions. |
| `results_scaling_swarm.json` | Cost per message stays flat as the swarm grows 1x to 64x, 5 repetitions. |
| `results_scaling_swarm_ml.json` | The same with the ML stage switched on. |
| `results_scaling_latency.json` | Send-to-processed latency (p50 / p95 / p99) at 1k to 50k msg/s. |
| `results_train_scale.json` | Training cost grows linearly with data (1x, 3x, 10x, 30x). |
| `results_confidence.json` | 95% confidence intervals for all of the above (Wilson, Clopper-Pearson, bootstrap, Student's t). |
| `docs/aws_final/logs/` | Full log of the run, and the detector, responder, sink and producer logs of each live run. |

Every results file records the machine (instance type, CPUs), Python and
library versions, and the code commit.

One honest caveat, already written into `results_live.json`: the forest and
the SPRT were trained on the recorded sessions (CriticalNode excluded), so
the live run shows the deployed system working end to end. How well it
generalises to an attack type it has never seen is the held-out evaluation
in `results_states.json` and `results_ml.json`, which stays as it is.

## Steps

### 1. Instance (EC2 console, region Stockholm `eu-north-1`)

Reuse the thesis instance if it still exists, or launch one as in
`docs/aws_setup.md`:

* **Type:** `c7i.2xlarge` (8 vCPUs, 16 GB). If you reuse an `m7i-flex.large`,
  change it while stopped: *Actions -> Instance settings -> Change instance type*.
* **AMI:** Ubuntu Server 24.04 LTS, 30 GB gp3.
* **IAM role:** `uav-thesis-ec2-role` (S3 on your bucket only), under
  *Advanced details -> IAM instance profile*, or for a running instance
  *Actions -> Security -> Modify IAM role*.
* **Security group:** port 22 inbound. For the browser terminal (*EC2
  Instance Connect*), allow source prefix list
  `com.amazonaws.eu-north-1.ec2-instance-connect`; for SSH from PowerShell
  (built into Windows) allow *My IP*. Nothing else is needed for this run.

Start it, select it, **Connect -> EC2 Instance Connect -> Connect**. A
terminal opens in the browser.

### 2. Software and code (first time only; skip what is already there)

```bash
sudo apt-get update
sudo apt-get install -y git docker.io docker-compose-v2 python3.12-venv tmux
sudo snap install aws-cli --classic
sudo systemctl enable --now docker
sudo usermod -aG docker $USER && newgrp docker
```

```bash
cd ~
git clone https://github.com/ashir-azeem-shahid/uav-trust-pipeline || true
cd uav-trust-pipeline
git fetch origin
git checkout claude/project-thread-v82rcv     # final code: PRs 2-6 + this run
git pull
[ -d bsc-reference ] || git clone https://github.com/MattFechack/Digital-Twin-framework-for-trust-evaluation-of-autonomous-drones bsc-reference
python3.12 -m venv .venv
. .venv/bin/activate && pip install -q -r requirements.txt
aws sts get-caller-identity          # must show assumed-role/uav-thesis-ec2-role
```

Once the pull requests are merged, use `git checkout main` instead.

### 3. Run it (inside tmux, so a dropped browser tab does not stop it)

```bash
tmux new -s final
cd ~/uav-trust-pipeline
bash tools/aws_final_run.sh s3://<your-bucket>
```

Leave it running. To close the browser tab safely: `Ctrl+B` then `D`. To
look again later: reconnect and `tmux attach -t final`.

Optional 3-minute smoke test first (local folder, tiny settings, numbers
not for the thesis): `QUICK=1 bash tools/aws_final_run.sh /tmp/smoke`.

### 4. Expected output (how to tell it worked)

The run prints one banner per phase, `== hh:mm:ss UTC  <n> <phase>`, from
1 to 11, and ends with `== ... done`. Along the way:

```
== 1 tests                              -> "NN passed", no "failed"
== 3 broker                             -> redpanda "(healthy)"
== 4 live run, clean ...                -> flight 1 ... flight 5,
                                           "sent 71,770 messages in ~290s",
                                           "responder actions on uav.action: ~30",
                                           "archive files written: 20"
== 5 live run, 5% benign faults ...     -> same, "... with fault trust_corrupt"
== 6 live results from the archive      -> for live and live-fault:
     live-flight-1  Critical Node      isolated 1/1  delay ~34s  type ok True  false isol. 0
     live-flight-2  MITM               isolated 1/1  delay ~45s  type ok True  false isol. 0
     live-flight-3  Data Manipulation  isolated 1/1  delay ~22s  ...
     live-flight-4  Data Manipulation  isolated 1/1  delay ~17s  ...
     live-flight-5  Sybil              isolated 8/8  delay ~15s  ...
     attacked drones isolated  12/12   honest falsely isolated 0/266
     storage: ~50 objects ... alerts with type: True
== 8 scaling ...                        -> four "saved results_scaling_*.json"
== 9 training scaling                   -> "saved results_train_scale.json"
== 10 confidence intervals              -> "wrote results_confidence.json"
== 11 bundle                            -> "Results are at s3://<bucket>/uav-final/<time>/results.tar.gz"
```

The live numbers above are what a test run of this exact script gave
against a real Redpanda broker. Small differences in delays or in drones
left in MONITOR are possible, because Kafka orders messages within a
partition only. A failed test, an unhealthy broker or a missing role stops
the script with a message saying which.

### 5. Bring the results back

The last phase packs everything into `results.tar.gz` and copies it to
`s3://<bucket>/uav-final/<time>/`. In the **S3 console**, open that folder,
select `results.tar.gz`, **Download**, and drop the file in the project
thread. It gets unpacked and committed to the branch from there, so no
GitHub token is ever put on the instance.

The live archive itself stays in the same S3 folder (`session=live-flight-1`
... and `_events/`, `_runs/`, `quarantine/`): screenshot that folder for
the storage chapter.

### 6. Stop the instance

```bash
docker compose down
```

Then **EC2 console -> Instance state -> Stop**. A stopped instance costs only
its disk.

## Cost (eu-north-1, on-demand, approximate)

* `c7i.2xlarge`: roughly 0.35-0.40 USD per hour; the run takes about
  45 minutes, so under 0.50 USD. Allow 1 USD for setup time.
* 30 GB gp3 disk: about 2.5 USD per month while the instance exists,
  stopped or not. Terminate it after the thesis if you no longer need it.
* S3: a few MB, negligible.

Forgetting to stop the instance is the only way this gets expensive: about
9 USD per day.

## Running one phase again

```bash
PHASES="broker live eval reports bundle" bash tools/aws_final_run.sh s3://<bucket>
PHASES="broker scaling confidence bundle" bash tools/aws_final_run.sh s3://<bucket>
```

Phase names: `tests model broker live eval reports scaling train confidence bundle`.
`live` trains the model bundle itself if `models/ml.joblib` is missing.
Each run writes to a new time-stamped S3 folder, so nothing is overwritten.
To redo only the scoring or the reports of an earlier live run, point the
script at its folder:

```bash
ARCHIVE=s3://<bucket>/uav-final/<time> PHASES="eval reports bundle" bash tools/aws_final_run.sh s3://<bucket>
```

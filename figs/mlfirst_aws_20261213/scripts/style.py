import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "pdf.fonttype": 42, "svg.fonttype": "none"})
import os
from pathlib import Path
_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parents[2]                       # repo root
RES = os.environ.get("UAV_FIG_RES", str(ROOT / "results_mlfirst_aws"))   # AWS run JSONs (byte-identical copies)
OUT = os.environ.get("UAV_FIG_OUT", str(_HERE.parent))                    # this folder
RUN = "AWS run 20261213T045352Z (EC2 c7i.2xlarge), pipeline commit d278c44"
M = [("rf", "RF", "Random Forest", "#0072B2", "o"), ("xgb", "XGBoost", "XGBoost", "#E69F00", "s"),
     ("svm", "SVM", "Support Vector Machine", "#CC79A7", "D"), ("knn", "kNN", "k-Nearest Neighbours", "#D55E00", "v"),
     ("lr", "LR", "Logistic Regression", "#555555", "P")]
A = [("CriticalNode", "Critical Node", "Critical\nNode"), ("DataManipulation", "Data Manipulation", "Data\nManip."),
     ("MITM", "MITM", "MITM"), ("Sybil", "Sybil", "Sybil")]
def save(fig, name):
    for ext in ("pdf", "svg"): fig.savefig(f"{OUT}/{name}.{ext}")
    fig.savefig(f"{OUT}/{name}.png", dpi=300); plt.close(fig)
def footer(fig, src, y=0.004):
    fig.text(0.5, y, f"Source: {RUN}; {src}", ha="center", va="bottom", fontsize=7.8, color="#555555")

import json, sys
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from grids import grid
from style import RES
MS = ["rf", "xgb", "svm", "knn", "lr"]
R = {m: json.load(open(f"{RES}/results_mlfirst_live_{m}_rec.json")) for m in MS}
for mode, t in (("live", "Live (Kafka, streaming decision)"), ("offline", "Offline (post-hoc, same sessions)")):
    pc = lambda m, a: R[m][mode]["per_class_ml_type"][a]
    grid(R, mode, t, "", f"results_mlfirst_live_<model>_rec.json, '{mode}' per_class_ml_type", f"G1G2_recorded_{mode}_f1_grid",
         metric=(lambda m, a: pc(m, a)["f1"], lambda m, a: f"P {pc(m, a)['precision']:.2f}"),
         ylab="F1 per attack class",
         subtitle=f"{t}: F1 per attack class and per ML model (5 recorded testbed flights, live at 1x;\n"
                  "F1 counts trustworthy nodes isolated with that attack type as false positives; label = F1 and P = precision)")

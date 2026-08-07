from .voprf import p384, ristretto
import sys

sys.modules["voprf.p384"] = p384
sys.modules["voprf.ristretto"] = ristretto

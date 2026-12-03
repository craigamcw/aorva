"""Public synthetic data only. Experimental accountant report, not a certified bound.
Never use this script on sensitive data: deterministic initialization, public metrics,
and uncontrolled local execution are intentional teaching choices.
"""
import argparse, json, time, statistics, math
import torch
from torch import nn
from torch.utils.data import TensorDataset, DataLoader


def run(seed, noise=None, epochs=10):
    torch.set_num_threads(1)
    torch.manual_seed(seed)
    x = torch.randn(1200, 2)
    y = (x[:, 0] * x[:, 1] > 0).long()
    loader = DataLoader(TensorDataset(x[:1000], y[:1000]), batch_size=50, shuffle=True)
    model = nn.Sequential(nn.Linear(2,16), nn.ReLU(), nn.Linear(16,2))
    optimizer = torch.optim.SGD(model.parameters(), lr=.2)
    engine = None
    delta = 1e-5
    if noise is not None:
        if not math.isfinite(noise) or noise <= 0:
            raise ValueError('noise must be positive and finite')
        from opacus import PrivacyEngine
        engine = PrivacyEngine(accountant='rdp')
        model, optimizer, loader = engine.make_private(module=model, optimizer=optimizer,
            data_loader=loader, noise_multiplier=noise, max_grad_norm=1.0, poisson_sampling=True, loss_reduction="sum")
    start = time.perf_counter()
    steps = 0
    for _ in range(epochs):
        for xx, yy in loader:
            optimizer.zero_grad()
            # Sum loss and clamp denominator to support an empty Poisson batch.
            loss = nn.functional.cross_entropy(model(xx), yy, reduction='sum')
            if engine is None:
                loss = loss / max(len(yy),1)
            loss.backward()
            optimizer.step()
            steps += 1
    elapsed = time.perf_counter() - start
    model.eval()
    with torch.no_grad():
        accuracy = (model(x[1000:]).argmax(1)==y[1000:]).float().mean().item()
    # The ACTUAL trained model weights, serialised to bytes: this file is the
    # protected ML model checkpoint (the transparency ledger checkpoint is
    # only supporting audit evidence). Bytes are exact; callers hash THEM.
    import io
    buf = io.BytesIO()
    torch.save(model.state_dict(), buf)
    weights_bytes = buf.getvalue()
    result = dict(seed=seed, epochs=epochs, steps=steps, accuracy=accuracy, seconds=elapsed,
                  torch_version=torch.__version__, dataset='synthetic-public-v1', private_training_requested=engine is not None)
    if engine:
        import opacus
        result.update(epsilon_estimate=float(engine.get_epsilon(delta)), delta=delta,
                      noise_multiplier=noise, max_grad_norm=1.0, accountant='rdp',
                      sampling='Poisson', sample_rate=1/len(loader), privacy_unit='record',
                      adjacency='add-remove (assumption to validate)', opacus_version=opacus.__version__,
                      release_eligible=False)
    result['weights_sha256'] = __import__('hashlib').sha256(weights_bytes).hexdigest()
    result['weights_bytes_len'] = len(weights_bytes)
    return result, weights_bytes


def run_dict(seed, noise=None, epochs=10):
    result, _weights = run(seed, noise, epochs)
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--noise', type=float, nargs='*', default=[]); p.add_argument('--epochs',type=int,default=10); p.add_argument('--seeds',type=int,nargs='+',default=[42,43,44]); a=p.parse_args()
    if a.epochs <= 0: p.error('epochs must be positive')
    out=[]
    for noise in [None]+a.noise:
        runs=[run_dict(s,noise,a.epochs) for s in a.seeds]
        out.append(dict(noise=noise,runs=runs,accuracy_mean=statistics.mean(r['accuracy'] for r in runs),accuracy_stdev=statistics.stdev(r['accuracy'] for r in runs) if len(runs)>1 else None))
    print(json.dumps(out,indent=2,allow_nan=False))

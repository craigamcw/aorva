"""Public synthetic classification exercise; no differential privacy claim."""
import json
import torch
from torch import nn


def run(seed=42):
    torch.manual_seed(seed)
    torch.set_num_threads(1)
    x = torch.randn(1200, 2)
    y = (x[:, 0] * x[:, 1] > 0).long()
    model = nn.Sequential(nn.Linear(2, 16), nn.ReLU(), nn.Linear(16, 2))
    optimizer = torch.optim.SGD(model.parameters(), lr=0.15)
    loss_fn = nn.CrossEntropyLoss()
    with torch.no_grad():
        initial = loss_fn(model(x[:1000]), y[:1000]).item()
    for _ in range(40):
        for ids in torch.randperm(1000).split(64):
            optimizer.zero_grad()
            loss = loss_fn(model(x[ids]), y[ids])
            loss.backward()
            optimizer.step()
    with torch.no_grad():
        final = loss_fn(model(x[:1000]), y[:1000]).item()
        accuracy = (model(x[1000:]).argmax(1) == y[1000:]).float().mean().item()
    return {"seed": seed, "torch": torch.__version__, "initial_train_loss": initial,
            "final_train_loss": final, "held_out_accuracy": accuracy, "private": False}

if __name__ == '__main__':
    print(json.dumps(run(), indent=2))

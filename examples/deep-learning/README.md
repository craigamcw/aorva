# Learning exercise: nonlinear classifier

Run `python train.py` with PyTorch installed. Synthetic inputs are two Gaussian features; the target is whether their product is positive. A hidden ReLU layer learns a nonlinear boundary. Cross entropy consumes logits, backpropagation computes gradients and SGD updates weights. The held-out 200 examples are not used for optimisation. This is NOT private training. The single seeded run is a smoke test, not a benchmark.

Maintainer exercises: derive the gradient of cross entropy with softmax; replace the network with a linear classifier and explain the result; implement the forward/backward pass independently; repeat with several seeds. Next integrate Opacus using supported adjacency/accountant assumptions and public evaluation, not a self-written DP mechanism.

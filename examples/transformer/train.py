"""Tiny causal decoder on synthetic repeating sequences. No DP claim."""
import torch, json
from torch import nn
class Decoder(nn.Module):
    def __init__(self,vocab=8,width=16,length=12):
        super().__init__(); self.token=nn.Embedding(vocab,width); self.pos=nn.Embedding(length,width)
        self.attn=nn.MultiheadAttention(width,2,batch_first=True); self.norm=nn.LayerNorm(width)
        self.ff=nn.Sequential(nn.Linear(width,width*2),nn.GELU(),nn.Linear(width*2,width)); self.norm2=nn.LayerNorm(width); self.head=nn.Linear(width,vocab)
    def forward(self,x):
        t=x.shape[1]; h=self.token(x)+self.pos(torch.arange(t,device=x.device)); mask=torch.ones(t,t,dtype=torch.bool,device=x.device).triu(1)
        a,_=self.attn(h,h,h,attn_mask=mask,need_weights=False); h=self.norm(h+a); return self.head(self.norm2(h+self.ff(h)))
def run():
    torch.manual_seed(42); torch.set_num_threads(1); m=Decoder(); opt=torch.optim.AdamW(m.parameters(),lr=.01)
    data=(torch.randint(0,8,(256,1))+torch.arange(13))%8
    def loss(d): return nn.functional.cross_entropy(m(d[:,:-1]).reshape(-1,8),d[:,1:].reshape(-1))
    with torch.no_grad(): initial=loss(data[200:]).item()
    for _ in range(15):
        for d in data[:200].split(32):
            opt.zero_grad(); l=loss(d); l.backward(); opt.step()
    m.eval()
    with torch.no_grad():
        final=loss(data[200:]).item(); x=data[:2,:-1].clone(); y=x.clone(); y[:,6:]=(y[:,6:]+1)%8
        causal=torch.allclose(m(x)[:,:6],m(y)[:,:6],atol=1e-6)
    assert causal
    return dict(seed=42,initial_held_out_loss=initial,final_held_out_loss=final,causal_prefix_test=causal,private=False,limitation='held-out examples share repeating patterns; not generalization or memorisation benchmark')
if __name__=='__main__': print(json.dumps(run(),indent=2))

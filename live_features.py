"""Common flow projection and low-memory inference for the two saved Keras architectures."""
import numpy as np

NAMES=['duration','packets_out','packets_in','bytes_out','bytes_in','mean_out','mean_in','tcp','udp','icmp']
def project(data):
    sp,dp,sb,db=[np.asarray(data[k],dtype=float) for k in ('spkts','dpkts','sbytes','dbytes')]
    proto=np.asarray(data['proto'])
    numeric=np.column_stack([data['dur'],sp,dp,sb,db,sb/np.maximum(sp,1),db/np.maximum(dp,1)])
    if not np.isfinite(numeric).all() or (numeric<0).any():
        raise ValueError("Invalid flow counters")
    return np.column_stack([np.log1p(numeric),proto=='tcp',proto=='udp',proto=='icmp'])

def predict_dl(name,w,x):
    def relu(v):
        return np.maximum(v,0)
    def conv(v,k,b):
        windows=np.lib.stride_tricks.sliding_window_view(v,k.shape[0],axis=1)
        return relu(np.einsum("bnck,kcf->bnf",windows,k)+b)
    x=x.astype("float32")
    if name=="Deep MLP":
        h=relu(relu(x@w[0]+w[1])@w[2]+w[3])
    elif name=="1D-CNN":
        h=conv(x[...,None],w[0],w[1])
        h=h[:,:h.shape[1]//2*2].reshape(len(x),-1,2,h.shape[2]).max(axis=2)
        h=relu(conv(h,w[2],w[3]).max(axis=1)@w[4]+w[5])
    else:
        raise ValueError(name)
    return 1/(1+np.exp(-np.clip((h@w[-2]+w[-1]).ravel(),-75,75)))

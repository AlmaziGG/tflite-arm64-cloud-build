"""Generate a small framed transport around the immutable recognizer loop."""
import hashlib
from pathlib import Path

def generate(src):
    raw=src.read_bytes().replace(b"\r\n",b"\n")
    if hashlib.sha256(raw).hexdigest()!="ae01c85217a77c2da6d66baa18e5a6d3f8753831974665ec65d946bc6e8c97f3":
        raise ValueError("baseline runner SHA")
    text=raw.decode()
    def sub(a,b):
        nonlocal text
        if text.count(a)!=1:raise ValueError("adapter source anchor")
        text=text.replace(a,b)
    sub('need((vad || std::string(argv[1])=="A") && (threads==1 || threads==2) && roll>=0,"profile");',
        'need((!strcmp(argv[1],"initial") || !strcmp(argv[1],"anywhere")) && !vad && threads==1 && !paced && endpoint==1 && roll==20 && !guard && !slow,"profile");')
    sub('Sample end=0;','printf("READY 1 %s\\n",OrtGetApiBase()->GetVersionString()); Sample end=0;')
    a=text.index("Block b{};size_t bytes=");z=text.index("b.n=bytes/2",a)
    text=text[:a]+'''int flags=getchar(); if(flags==EOF){need(!ferror(stdin),"input");break;}
        unsigned char sz[2];need(flags<=1 && fread(sz,1,2,stdin)==2,"frame");
        size_t bytes=(sz[0]+256u*sz[1])*2u; Block b{};
        need(bytes && bytes<=640 && fread(b.pcm.data(),1,bytes,stdin)==bytes,"frame size");
        if(flags){session.close();session.open(end);}
        Sample candidate=0;
        '''+text[z:]
    a=text.index("for(int policy=0;policy<3;++policy)");z=text.index("\n            }",a)
    text=text[:a]+'''bool initial=!strcmp(argv[1],"initial");
                auto& decision=session.decisions[0];
                if(decision.poll(initial?int(w.initial):w.hits,end,true,false))candidate=decision.candidate;'''+text[z:]
    a=text.index('fprintf(stderr,"B ');z=text.index(";",a)
    text=text[:a]+'printf("FRAME %lld %lld\\n",(long long)end,(long long)candidate)'+text[z:]
    sub('fprintf(stderr,"D %.5f %.5f\\n",elapsed(t),cpu()-c);','(void)t; (void)c;')
    return text

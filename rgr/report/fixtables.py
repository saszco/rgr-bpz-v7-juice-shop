import re,sys
def fix(md):
    lines=md.split('\n'); out=[]; i=0
    while i<len(lines):
        if lines[i].startswith('|') and i+1<len(lines) and re.match(r'^\|[-| ]+\|$',lines[i+1]):
            j=i
            while j<len(lines) and lines[j].startswith('|'): j+=1
            blk=[lines[i]]+lines[i+2:j]; rows=[]
            for l in blk:
                cells=[c.strip() for c in l.strip('|').split('|')]
                cells=[re.sub(r'/(?=[A-Z]{1,2}:)', r'/\\allowbreak{}', c) if c.startswith('AV:') else c for c in cells]
                rows.append(cells)
            n=len(rows[0]); w=[]
            for c in range(n):
                cs=[r[c] if c<len(r) else '' for r in rows]
                def vis(s):
                    s=s.replace('\\allowbreak{}','').replace('**','')
                    return len(s)+0.3*len(''.join(re.findall(r'`([^`]*)`',s)))
                longest=max(max([vis(t) for t in re.split(r'[\s/]+',x) if t] or [0]) for x in cs)
                m=max(vis(x) for x in cs); avg=sum(vis(x) for x in cs)/len(cs)
                w.append(int(max(longest*1.3+3, min(60,0.45*m+0.55*avg+2))))
            out.append('| '+' | '.join(rows[0])+' |'); out.append('|'+'|'.join('-'*x for x in w)+'|')
            for r in rows[1:]: out.append('| '+' | '.join(r)+' |')
            i=j
        else: out.append(lines[i]); i+=1
    return '\n'.join(out)
src=open(sys.argv[1]).read()
open(sys.argv[2],'w').write(fix(src))

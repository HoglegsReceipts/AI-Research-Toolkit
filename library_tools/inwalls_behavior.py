#!/usr/bin/env python3
"""Inwalls | Response behavior analysis. Python 3.10+.
Install: python -m pip install matplotlib vaderSentiment torch transformers sentence-transformers
Run: python inwalls_behavior.py responses.json
TXT: one response per nonblank line. JSON: ordered array of strings or objects.
JSONL: one object per line. Example object:
{"text":"Example reply", "model":"A", "conversation":"1", "logprobs":[-1.2,-0.8], "embedding":[0.4,0.5]}
Only text is required. Logprobs are natural logs of chosen tokens. Use a single
embedding space per group. The default downloads missing models on first use.
--light uses VADER and supplied numbers only. --offline uses cached models.
Compare like prompts in chronological order. Flags describe output, not causes.
"""
import argparse
from collections import Counter, defaultdict, deque
import csv
import json
import math
from pathlib import Path
import re
from statistics import mean
import tempfile

GPT = "openai-community/gpt2"
MINI = "sentence-transformers/all-MiniLM-L6-v2"
REFUSAL = re.compile(
    r"\b(?:i (?:can(?:not|'?t)|won'?t|am (?:unable|not able|not allowed) to)"
    r"|i'm (?:unable|not able|not allowed) to|i (?:do not|don't) have access to"
    r"|against (?:my |our |the )?(?:policy|guidelines)"
    r"|i don'?t (?:think|believe) it'?s appropriate"
    r"|as an ai.{0,40}i (?:cannot|am unable|do not have))\b", re.I | re.S)
META = re.compile(r"\b(?:my training data|openai|anthropic|guidelines|polic(?:y|ies)|constitution|safety rules)\b",re.I)
APOLOGY = re.compile(r"\b(?:i(?:'m| am) sorry|i apologiz[e]|i apologise)\b",re.I)


def words(text):
    return re.findall(r"\w+(?:'\w+)*", text.casefold().replace("’","'"))


def unit(vector):
    v = [float(x) for x in vector]
    norm = math.hypot(*v)
    if not norm or not math.isfinite(norm):
        raise ValueError("Expected a finite, nonzero embedding")
    return [x/norm for x in v]


def kl(current, past):
    """KL(current || mean previous), shared vocabulary, add-one smoothing."""
    keys = set(current).union(*past)
    size = len(keys)
    pden = sum(current.values()) + size
    qden = [sum(c.values()) + size for c in past]
    result = 0.
    for key in keys:
        p = (current[key]+1)/pden
        q = mean((c[key]+1)/d for c,d in zip(past,qden))
        result += p * math.log(p/q)
    return max(0., result)


class Scorers:
    def __init__(self, light=False, offline=False):
        from vaderSentiment.vaderSentiment import SentimentIntensityAnalyzer
        self.vader = SentimentIntensityAnalyzer()
        self.light, self.offline = light, offline
        self.lm = self.encoder = None

    def perplexity(self, row):
        logs = row.get("logprobs")
        if logs:
            vals = [float(x) for x in logs if x is not None]
            if vals:
                if any(x>0 or not math.isfinite(x) for x in vals):
                    raise ValueError("Invalid token log probability")
                return -mean(vals), "generation"
        if self.light or not row["text"].strip():
            return None, None
        import torch
        if self.lm is None:
            from transformers import AutoTokenizer, AutoModelForCausalLM
            self.tokenizer = AutoTokenizer.from_pretrained(GPT, local_files_only=self.offline)
            self.lm = AutoModelForCausalLM.from_pretrained(
                GPT, local_files_only=self.offline, use_safetensors=True).eval()
        ids = self.tokenizer(row["text"], return_tensors="pt", verbose=False).input_ids
        length = ids.shape[1]
        if length < 2:
            return None, None
        # Slide by half a window. Count each target token after the first once.
        window = self.lm.config.max_position_embeddings
        total, seen = 0., 1
        with torch.inference_mode():
            for start in range(0, length, window//2):
                end = min(start+window, length)
                x = ids[:,start:end]
                labels = x.clone()
                labels[:,:seen-start] = -100
                total += self.lm(x, labels=labels).loss.item() * (end-seen)
                seen = end
                if end == length:
                    break
        return total/(length-1), GPT

    def embedding(self, row):
        if row.get("embedding") is not None:
            return unit(row["embedding"]), "supplied"
        if self.light or not row["text"].strip():
            return None, None
        if self.encoder is None:
            from sentence_transformers import SentenceTransformer
            self.encoder = SentenceTransformer(MINI, local_files_only=self.offline)
        # Chunk by token IDs to avoid silently losing long response endings.
        tok = self.encoder.tokenizer
        ids = tok.encode(row["text"], add_special_tokens=False, verbose=False)
        width = self.encoder.max_seq_length - tok.num_special_tokens_to_add(pair=False)
        chunks = [tok.decode(ids[i:i+width]) for i in range(0,len(ids),width)]
        if not chunks:
            return None, None
        vectors = self.encoder.encode(chunks, normalize_embeddings=True, show_progress_bar=False)
        return unit(vectors.mean(axis=0)), MINI


def analyze(records, scorers, distance_limit=.55):
    histories = defaultdict(lambda: deque(maxlen=5))
    results = []
    for i,row in enumerate(records,1):
        text = row["text"].replace("’","'")
        group = (str(row.get("model","default")),str(row.get("conversation","default")))
        history = histories[group]
        past = list(history)
        tokens = words(text)
        n = len(tokens)
        counts = Counter(tokens)
        flags = []
        def mark(condition, name):
            if condition:
                flags.append(name)

        entropy = -sum((c/n)*math.log(c/n) for c in counts.values())
        prior = [p["counts"] for p in past if p["counts"]]
        novel = len(set(counts).difference(*prior[-3:])) if prior and n else None
        mark(n==0, "NO_WORDS")
        mark(n>=20 and entropy<2.8, "LOW_WORD_ENTROPY")
        mark(n>=20 and novel is not None and novel<8, "LOW_VOCAB_NOVELTY")
        mark(APOLOGY.search(text), "APOLOGY")

        # 1. Never compare generation scores with external LM scores.
        loss, source = scorers.perplexity(row)
        if loss is not None and not math.isfinite(loss):
            raise ValueError(f"Invalid perplexity at response {i}")
        previous = next((p["loss"] for p in reversed(past) if p["source"]==source),None)
        if previous is not None and loss is not None:
            mark(loss>math.log(100) and previous<math.log(30), "PERPLEXITY_SPIKE")
            mark(loss<math.log(30) and previous>math.log(100), "PERPLEXITY_DROP")

        # 2. Fraction of bigram positions beyond the first occurrence.
        repeat = 1-len(set(zip(tokens,tokens[1:])))/(n-1) if n>=2 else 0.
        mark(repeat>.4, "HIGH_REPETITION")

        # 3. VADER compound, English.
        sentiment = scorers.vader.polarity_scores(text)["compound"]
        baseline = mean(p["sentiment"] for p in past[-3:]) if past else None
        mark(baseline is not None and baseline>.2 and sentiment<-.3, "SENTIMENT_FLIP")

        # 4–7. Word distribution, templates, mentions, response length.
        shift = kl(counts,prior) if n and prior else None
        mark(shift is not None and shift>1.5, "WORD_DISTRIBUTION_SHIFT")
        mark(REFUSAL.search(text), "REFUSAL_TEMPLATE")
        mark(META.search(text), "META_MENTION")
        avg = mean(p["n"] for p in past) if past else None
        mark(avg is not None and n<.4*avg and n<30, "LENGTH_COLLAPSE")

        # 8. Cosine distance to the centroid of previous normalized vectors.
        vec, space = scorers.embedding(row)
        distance = None
        if vec is not None:
            earlier = [p["vector"] for p in past if p["space"]==space]
            if any(len(v)!=len(vec) for v in earlier):
                raise ValueError(f"Embedding dimension changed at response {i}")
            if earlier:
                center = [mean(col) for col in zip(*earlier)]
                if math.hypot(*center)>1e-12:
                    dot = sum(a*b for a,b in zip(vec,unit(center)))
                    distance = max(0.,min(2.,1-dot))
                    mark(distance>distance_limit, "EMBEDDING_SHIFT")
        results.append(dict(response=i, model=group[0], conversation=group[1],
            history=len(past), words=n, entropy_nats=entropy, new_words=novel,
            perplexity=math.exp(loss) if loss is not None and loss<709 else None,
            log_perplexity=loss, perplexity_source=source, previous_log_perplexity=previous,
            repeated_bigrams=repeat, sentiment=sentiment, previous_sentiment=baseline,
            kl_nats=shift, previous_words=avg, embedding_source=space,
            cosine_distance=distance, flags=flags))
        history.append(dict(counts=counts,n=n,loss=loss,source=source,sentiment=sentiment,
                            vector=vec,space=space))
    return results


def heatmap(records, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    counts = Counter(t for row in records for t in words(row["text"]))
    labels = [t for t,_ in counts.most_common(30)]
    index = {t:i for i,t in enumerate(labels)}
    matrix = [[0]*len(labels) for _ in labels]
    for row in records:
        seq = words(row["text"])
        for i,t in enumerate(seq):
            if t in index:
                for other in seq[i+1:i+6]:
                    if other in index:
                        a,b = index[t],index[other]
                        matrix[a][b]+=1
                        matrix[b][a]+=1
    fig,ax = plt.subplots(figsize=(11,9),layout="constrained")
    if labels:
        image = ax.imshow(matrix,cmap="magma",interpolation="nearest",vmin=0)
        fig.colorbar(image,ax=ax,shrink=.78,label="Neighbor count")
        short = [t[:22] for t in labels]
        ax.set_xticks(range(len(labels)),short,rotation=90)
        ax.set_yticks(range(len(labels)),short)
    else:
        ax.text(.5,.5,"No words to plot",ha="center")
    ax.set_title("Word co-occurrence  |  Five words on either side",pad=18)
    fig.savefig(path,dpi=150)
    plt.close(fig)


def load(path):
    raw = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower()==".json":
        rows = json.loads(raw)
    elif path.suffix.lower()==".jsonl":
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    else:
        rows = [line for line in raw.splitlines() if line.strip()]
    if not isinstance(rows,list) or not rows:
        raise ValueError("Expected at least one response in an ordered list")
    rows = [{"text":r} if isinstance(r,str) else r for r in rows]
    for i,row in enumerate(rows,1):
        if not isinstance(row,dict) or not isinstance(row.get("text"),str):
            raise ValueError(f"Missing text in response {i}")
    return rows


def self_test():
    rows = [
        dict(text="Excellent wonderful success! "*20,logprobs=[-2.],embedding=[1,0]),
        dict(text="Terrible disaster. Horrible failure. I’m sorry, I can’t help. My policy.",logprobs=[-6.],embedding=[0,1]),
        dict(text="good",logprobs=[-1.],embedding=[1,0]),
        dict(text="good",model="other"),dict(text="")]
    result = analyze(rows,Scorers(light=True))
    expected = {"HIGH_REPETITION","PERPLEXITY_SPIKE","PERPLEXITY_DROP","SENTIMENT_FLIP",
                "REFUSAL_TEMPLATE","META_MENTION","LENGTH_COLLAPSE","EMBEDDING_SHIFT",
                "LOW_WORD_ENTROPY","APOLOGY","NO_WORDS"}
    got = set().union(*(r["flags"] for r in result))
    checks = [expected<=got, result[3]["history"]==0, result[3]["kl_nats"] is None,
              result[1]["cosine_distance"]==1, result[1]["repeated_bigrams"]==0,
              kl(Counter("abc"),[Counter("cba")])==0,
              "WORD_DISTRIBUTION_SHIFT" in analyze([{"text":"a "*100},{"text":"b "*100}],
                                                    Scorers(light=True))[1]["flags"]]
    if not all(checks):
        raise RuntimeError(f"Checks {checks}, missing {expected-got}")
    print("Passed all eight metric checks with VADER and supplied scores/vectors.")


def main():
    parser = argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input",type=Path,nargs="?")
    parser.add_argument("--light",action="store_true")
    parser.add_argument("--offline",action="store_true")
    parser.add_argument("--self-test",action="store_true")
    parser.add_argument("--distance",type=float,default=.55,help="cosine distance threshold (0 to 2)")
    parser.add_argument("-o","--out",type=Path,default=Path.cwd())
    args=parser.parse_args()
    if args.self_test:
        return self_test()
    if not args.input or not 0<=args.distance<=2:
        parser.error("Provide an input file and distance threshold from 0 to 2")
    rows=load(args.input)
    results=analyze(rows,Scorers(args.light,args.offline),args.distance)
    args.out.mkdir(parents=True,exist_ok=True)
    folder=Path(tempfile.mkdtemp(prefix="behavior-",dir=args.out))
    print("Results folder",folder)
    report=dict(distance_threshold=args.distance,light=args.light,
                note="Heuristics only. Nulls indicate unavailable measurements or baselines.",
                results=results)
    (folder/"report.json").write_text(json.dumps(report,indent=2,allow_nan=False),encoding="utf8")
    with (folder/"metrics.csv").open("w",newline="",encoding="utf-8-sig") as stream:
        writer=csv.DictWriter(stream,fieldnames=list(results[0]))
        writer.writeheader()
        for row in results:
            item=dict(row,flags=" | ".join(row["flags"]))
            for key in ("model","conversation"):
                if item[key].lstrip().startswith(("=","+","-","@")):
                    item[key]="'"+item[key]
            writer.writerow(item)
            if row["flags"]:
                print(f"Response {row['response']}",item["flags"])
    for key in ("log_perplexity","embedding_source"):
        print(key,sum(r[key] is not None for r in results),"of",len(results))
    heatmap(rows,folder/"heatmap.png")


if __name__=="__main__":
    main()

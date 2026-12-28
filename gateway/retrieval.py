"""Local BM25 + TF-IDF + token-overlap retrieval. No external APIs."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

TOKEN_RE = re.compile(r"[a-z0-9_]+")


def tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall((text or "").lower())


def tool_document(tool: dict[str, Any]) -> str:
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    prop_text = " ".join(
        f"{name} {spec.get('description', '')}" for name, spec in props.items()
    )
    return " ".join(
        [
            tool.get("name", "").replace("_", " "),
            tool.get("name", ""),
            tool.get("description", ""),
            tool.get("domain", ""),
            " ".join(tool.get("keywords") or []),
            prop_text,
        ]
    )


@dataclass
class RetrievalHit:
    name: str
    score: float
    tool: dict[str, Any]


class HybridRetriever:
    def __init__(self, tools: list[dict[str, Any]]) -> None:
        self.tools = tools
        self.docs = [tokenize(tool_document(tool)) for tool in tools]
        self.doc_lens = [len(doc) or 1 for doc in self.docs]
        self.avgdl = sum(self.doc_lens) / max(len(self.doc_lens), 1)
        self.df: Counter[str] = Counter()
        for doc in self.docs:
            self.df.update(set(doc))
        self.n = len(self.docs)
        self.k1 = 1.5
        self.b = 0.75

    def _idf(self, term: str) -> float:
        df = self.df.get(term, 0)
        return math.log(1 + (self.n - df + 0.5) / (df + 0.5))

    def _bm25(self, query: list[str], doc: list[str], dl: int) -> float:
        tf = Counter(doc)
        score = 0.0
        for term in query:
            if term not in tf:
                continue
            freq = tf[term]
            denom = freq + self.k1 * (1 - self.b + self.b * dl / self.avgdl)
            score += self._idf(term) * (freq * (self.k1 + 1)) / denom
        return score

    def _tfidf_cosine(self, query: list[str], doc: list[str]) -> float:
        if not query or not doc:
            return 0.0
        qtf = Counter(query)
        dtf = Counter(doc)
        terms = set(qtf) | set(dtf)
        dot = q_norm = d_norm = 0.0
        for term in terms:
            idf = self._idf(term)
            qw = qtf.get(term, 0) * idf
            dw = dtf.get(term, 0) * idf
            dot += qw * dw
            q_norm += qw * qw
            d_norm += dw * dw
        if q_norm == 0 or d_norm == 0:
            return 0.0
        return dot / math.sqrt(q_norm * d_norm)

    def _overlap(self, query: list[str], doc: list[str]) -> float:
        if not query:
            return 0.0
        qset, dset = set(query), set(doc)
        return len(qset & dset) / len(qset)

    def score(self, query: str, index: int) -> float:
        q = tokenize(query)
        doc = self.docs[index]
        bm25 = self._bm25(q, doc, self.doc_lens[index])
        tfidf = self._tfidf_cosine(q, doc)
        overlap = self._overlap(q, doc)
        name = self.tools[index]["name"]
        name_bonus = 0.35 if name.replace("_", " ") in query.lower() or name in query.lower() else 0.0
        # Normalize BM25 roughly into 0-1 by a soft cap.
        bm25_n = bm25 / (bm25 + 4.0)
        return 0.45 * bm25_n + 0.30 * tfidf + 0.25 * overlap + name_bonus

    def rank(self, query: str) -> list[RetrievalHit]:
        hits = [
            RetrievalHit(self.tools[i]["name"], self.score(query, i), self.tools[i])
            for i in range(len(self.tools))
        ]
        hits.sort(key=lambda hit: hit.score, reverse=True)
        return hits

    def top_k(
        self,
        query: str,
        k: int = 8,
        min_score: float = 0.08,
        allowed: set[str] | None = None,
    ) -> tuple[list[RetrievalHit], list[str]]:
        ranked = self.rank(query)
        visible: list[RetrievalHit] = []
        hidden: list[str] = []
        for hit in ranked:
            if allowed is not None and hit.name not in allowed:
                hidden.append(hit.name)
                continue
            if hit.score >= min_score and len(visible) < k:
                visible.append(hit)
            else:
                hidden.append(hit.name)
        return visible, hidden

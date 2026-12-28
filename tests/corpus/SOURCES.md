# Corpus sources

Samples are downloaded on demand by `tests/fetch_corpus.py` and are never committed to git. The table below is read by the script, so keep its six columns in this order. Do not use the pipe character inside any cell.

A `sha256` value of `pending` means the sample is downloaded and its hash is printed, so it can be pinned here.

| id | label | filename | url | sha256 | license |
|---|---|---|---|---|---|
| loghub-linux-2k | linux/syslog | Linux_2k.log | https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log | b3e20bc1afe732ab1bf3ed1de4bf9c809e4194e02f7dea911d918e5342e8e173 | loghub: free for research and academic use with attribution; cite the loghub paper and link the repository |
| zeek-btest-opt-basic-conn | network/zeek | conn.log | https://raw.githubusercontent.com/zeek/zeek/13366d62d5eff903623ccc9bd00491f438098b85/testing/btest/Baseline/opt.basic/conn.log | ef8a120837353df085c41045653a3563a96fbff2575a0bad7dd492d73d6a360a | BSD-3-Clause, Regents of the University of California (Zeek); keep the copyright notice |
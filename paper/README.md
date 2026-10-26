# Paper

`main.tex` is the paper in ACM double-column format (`acmart`, `sigconf`), with
`references.bib`. `main.pdf` is the latest build.

Build with a TeX distribution that includes `acmart` (TeX Live, MiKTeX, or TinyTeX with
`tlmgr install acmart`):

```bash
latexmk -pdf main.tex
```

Every number in the paper comes from
`python adversarial_tests/delegation_eval/paper_numbers.py` (evaluation) or
`python adversarial_tests/delegation_eval/overhead.py --runs 300` (cost), run from the
repository root.

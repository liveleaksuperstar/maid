# Technical report

**Receipts Aren't Proof: Small local models, cited reverse-engineering claims, and how often
they turn out to be true** (December 2026, revised)

- [maid-paper.pdf](maid-paper.pdf): the report (10 pages).
- [maid-paper.tex](maid-paper.tex): its LaTeX source. Build with `pdflatex maid-paper.tex`, twice.
- [figures.py](figures.py): draws the figures in [fig/](fig/) from the numbers in the report's tables
  (`python docs/paper/figures.py`; needs matplotlib).
- [data/](data/): run logs, graded sheets and notes the report cites that are not elsewhere
  in the repository. Appendix A of the report maps every number to its source file.

The report is a preprint-style write-up of maid's accuracy measurements. It has not been
peer reviewed. Its findings rest on one small test binary and four small held-out programs,
graded mostly by language models, as its limitations section explains.

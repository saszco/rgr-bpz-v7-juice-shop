#!/bin/sh
cd "$(dirname "$0")"
(cat body1.md; echo; echo; cat body2.md) > raw.md
python3 fixtables.py raw.md report.md
pandoc report.md -f markdown+pipe_tables -o report.pdf --pdf-engine=xelatex --syntax-highlighting=none \
  -V documentclass=extarticle -V fontsize=14pt -V mainfont="Times New Roman" -V monofont="Menlo" -V lang=uk \
  -V geometry:a4paper -V geometry:left=25mm -V geometry:right=10mm -V geometry:top=20mm -V geometry:bottom=20mm \
  -H header.tex -B title.tex

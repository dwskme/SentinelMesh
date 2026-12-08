# Publishing `case-study/` to Your Personal Website

Every markdown file in `case-study/` uses standard YAML frontmatter (`title`, `subtitle`, `date`, `slug`, `order`, `status`, `tags`, `readingTime`, `summary`), so you can drop the folder straight into:
- **Astro** (`src/content/blog/sentinelmesh/`)
- **Next.js + MDX / Contentlayer / Velite** (`content/case-study/`)
- **Docusaurus / VitePress**

## Exporting Standalone SVGs from `diagrams/*.mmd`

If your website doesn't render Mermaid in the browser, export all `.mmd` files to crisp SVGs in one command:

```bash
for f in case-study/diagrams/*.mmd; do
  npx -y @mermaid-js/mermaid-cli -i "$f" -o "case-study/assets/$(basename "$f" .mmd).svg" -t dark -b transparent
done
```

import DOMPurify from "dompurify";
import { marked } from "marked";

marked.setOptions({
  gfm: true,
  breaks: true,
});

const ALLOWED_TAGS = [
  "p", "br", "hr",
  "strong", "em", "del", "s",
  "code", "pre",
  "h1", "h2", "h3", "h4", "h5", "h6",
  "ul", "ol", "li",
  "a", "img",
  "table", "thead", "tbody", "tr", "th", "td",
  "blockquote",
];

const ALLOWED_ATTR = [
  "href", "src", "alt", "title", "target", "rel", "rowspan", "colspan", "align",
];

/** 将 GitHub Release Notes 转换为可安全插入页面的 GFM HTML。 */
export function markdownToHTML(source: string): string {
  if (!source) return "";

  const normalized = source.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const rawHTML = marked.parse(normalized, { async: false }) as string;

  return DOMPurify.sanitize(rawHTML, {
    ALLOWED_TAGS,
    ALLOWED_ATTR,
    ALLOW_DATA_ATTR: false,
  });
}

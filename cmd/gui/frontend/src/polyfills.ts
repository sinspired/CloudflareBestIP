// 旧版 Android WebView 兼容：Marked 使用 String/Array.prototype.at。
// 该补丁只补齐缺失的运行时 API，不改变 Markdown 解析路径。
if (typeof String.prototype.at !== 'function') {
  Object.defineProperty(String.prototype, 'at', {
    configurable: true,
    writable: true,
    value: function (this: string, index: number): string | undefined {
      const source = String(this);
      let position = Math.trunc(index) || 0;
      if (position < 0) position += source.length;
      if (position < 0 || position >= source.length) return undefined;
      return source.charAt(position);
    },
  });
}

if (typeof Array.prototype.at !== 'function') {
  Object.defineProperty(Array.prototype, 'at', {
    configurable: true,
    writable: true,
    value: function <T>(this: T[], index: number): T | undefined {
      const length = this.length >>> 0;
      let position = Math.trunc(index) || 0;
      if (position < 0) position += length;
      if (position < 0 || position >= length) return undefined;
      return this[position];
    },
  });
}

// 兼容不支持 String.prototype.replaceAll 的旧版 Android WebView
if (typeof String.prototype.replaceAll !== 'function') {
  Object.defineProperty(String.prototype, 'replaceAll', {
    configurable: true,
    writable: true,
    value: function (
      this: string,
      searchValue: string | RegExp,
      replaceValue: string | ((substring: string, ...args: any[]) => string)
    ): string {
      const source = String(this);

      // 正则表达式必须带 g 标志
      if (Object.prototype.toString.call(searchValue) === '[object RegExp]') {
        const regex = searchValue as RegExp;

        if (!regex.global) {
          throw new TypeError('replaceAll requires a global RegExp');
        }

        return source.replace(regex, replaceValue as any);
      }

      // 将普通字符串转义为正则表达式，避免特殊字符被当作正则语法
      const search = String(searchValue);
      const escaped = search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

      return source.replace(
        new RegExp(escaped || '(?:)', 'g'),
        replaceValue as any
      );
    }
  });
}

// 兼容旧版 Android WebView：Array.prototype.flatMap（ES2019）。
if (typeof Array.prototype.flatMap !== 'function') {
  Object.defineProperty(Array.prototype, 'flatMap', {
    configurable: true,
    writable: true,
    value: function <T, U>(this: T[], callback: (value: T, index: number, array: T[]) => U | U[], thisArg?: unknown): U[] {
      const source = Object(this) as T[];
      const output: U[] = [];
      for (let index = 0; index < source.length; index++) {
        if (!(index in source)) continue;
        const mapped = callback.call(thisArg, source[index], index, source);
        if (Array.isArray(mapped)) {
          for (let inner = 0; inner < mapped.length; inner++) {
            if (inner in mapped) output.push(mapped[inner] as U);
          }
        } else {
          output.push(mapped as U);
        }
      }
      return output;
    }
  });
}

// String.prototype.matchAll is newer than the Chrome 64 WebView baseline.
// The frontend only needs global RegExp matching, so provide a small iterator
// compatible implementation for older embedded browsers.
if (typeof String.prototype.matchAll !== 'function') {
  Object.defineProperty(String.prototype, 'matchAll', {
    configurable: true,
    writable: true,
    value: function (this: string, expression: RegExp): IterableIterator<RegExpMatchArray> {
      if (!(expression instanceof RegExp)) {
        throw new TypeError('matchAll requires a RegExp');
      }
      if (!expression.global) {
        throw new TypeError('matchAll requires a global RegExp');
      }
      const source = String(this);
      const matcher = new RegExp(expression.source, expression.flags);
      matcher.lastIndex = expression.lastIndex;
      const matches: RegExpMatchArray[] = [];
      let match: RegExpExecArray | null;
      while ((match = matcher.exec(source)) !== null) {
        matches.push(match as RegExpMatchArray);
        // Avoid an infinite loop when a global expression matches an empty string.
        if (match[0] === '') matcher.lastIndex += 1;
      }
      return matches[Symbol.iterator]() as IterableIterator<RegExpMatchArray>;
    },
  });
}

// ParentNode.replaceChildren is missing in older Android System WebView builds.
// Keep this compatibility shim centralized so UI code can use the standard API.
const parentNodePrototypes: Array<{ replaceChildren?: (...nodes: Array<Node | string>) => void }> = [];
if (typeof Element !== 'undefined') parentNodePrototypes.push(Element.prototype);
if (typeof Document !== 'undefined') parentNodePrototypes.push(Document.prototype);
if (typeof DocumentFragment !== 'undefined') parentNodePrototypes.push(DocumentFragment.prototype);

for (const prototype of parentNodePrototypes) {
  if (typeof prototype.replaceChildren === 'function') continue;
  Object.defineProperty(prototype, 'replaceChildren', {
    configurable: true,
    writable: true,
    value: function (this: ParentNode, ...nodes: Array<Node | string>): void {
      while (this.firstChild) this.removeChild(this.firstChild);
      for (const node of nodes) {
        this.appendChild(node instanceof Node ? node : document.createTextNode(String(node)));
      }
    },
  });
}

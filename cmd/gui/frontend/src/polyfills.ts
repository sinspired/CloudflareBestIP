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
/* Public, same-origin metadata only. No account credentials or API tokens. */
(() => {
  const mount = document.querySelector('#package-metadata');
  const add = (parent, tag, text, cls) => {
    const node = document.createElement(tag);
    node.textContent = text;
    if (cls) node.className = cls;
    parent.append(node);
    return node;
  };
  async function load() {
    try {
      const base = new URL('../bese/sky/', location.href);
      const response = await fetch(new URL(`manifest.json?t=${Date.now()}`, base), {cache: 'no-store'});
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const index = await response.json();
      const fragment = document.createDocumentFragment();
      await Promise.all(['cn', 'intl'].map(async region => {
        const row = index.regions?.[region];
        const article = document.createElement('article');
        add(article, 'strong', region === 'cn' ? '国服 · 网易' : '国际服 · 华为');
        if (!row?.current) {
          add(article, 'p', row?.status === 'failed' ? '本次读取失败，尚无成功结果' : '等待首次更新', 'muted');
          return {region, article};
        }
        const version = row.current;
        add(article, 'p', `${version.version} · ${version.version_code}`);
        add(article, 'p', version.package, 'muted');
        if (row.status === 'failed') add(article, 'p', '本次读取失败，下面保留上次成功结果', 'muted');
        const generated = new Date(version.generated_at);
        if (Number.isFinite(generated.getTime())) {
          add(article, 'p', `数据更新：${generated.toLocaleString('zh-CN', {timeZone: 'Asia/Shanghai', hour12: false})}`, 'muted');
        }
        for (const [file, label] of [['build-config.json', '版本 / key'], ['map-hashes.json', '地图哈希'],
                                     ['map-hashes.csv', 'CSV'], ['netversion.json', '后五项']]) {
          const link = add(article, 'a', label);
          link.href = new URL(`${region}/${file}`, base).href;
          link.target = '_blank';
          link.rel = 'noopener';
        }
        if (region === 'cn') {
          const link = add(article, 'a', 'key 分段解析记录');
          link.href = new URL(`${region}/ntcfgss.json`, base).href;
          link.target = '_blank';
          link.rel = 'noopener';
        }
        try {
          const net = await fetch(new URL(`${region}/netversion.json?t=${Date.now()}`, base), {cache: 'no-store'});
          if (!net.ok) throw new Error('NetVersion unavailable');
          const values = await net.json();
          if (values.package !== version.package || values.version_code !== version.version_code) {
            throw new Error('Version mismatch');
          }
          const tail = values.tail5 || values.package_tail5;
          if (Array.isArray(tail) && tail.length === 5) {
            add(article, 'p', `后五项：${tail.map(x => x === null ? '待解析' : x).join(' / ')}`);
          }
          if (values.source_note) add(article, 'p', values.source_note, 'muted');
          if (Array.isArray(tail) && tail.some(x => x === null)) {
            add(article, 'p', '部分字段需要运行时数据，当前保持待解析', 'muted');
          }
        } catch {
          add(article, 'p', '后五项尚未完整解析，可查看 JSON 状态', 'muted');
        }
        return {region, article};
      })).then(rows => rows.forEach(({article}) => fragment.append(article)));
      mount.replaceChildren(fragment);
    } catch {
      mount.textContent = '版本数据暂时无法读取，请稍后刷新。';
    }
  }
  load();
})();

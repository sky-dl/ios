(() => {
  const $ = id => document.getElementById(id);
  const base = new URL('../bese/sky/', location.href);
  let region = 'cn', serial = 0, rows = [], currentKey = '';
  function filter() {
    const text = $('search').value.trim().toLowerCase();
    const body = document.createDocumentFragment();
    for (const row of rows.filter(r => `${r.scene} ${r.level_id} ${r.short_hash ?? ''}`.toLowerCase().includes(text))) {
      const tr = document.createElement('tr');
      for (const value of [row.scene, row.level_id, row.short_hash ?? '待解析', row.status === 'base_resource_hash' ? '包内计算' : row.status]) {
        const td = document.createElement('td'); td.textContent = value; tr.append(td);
      }
      body.append(tr);
    }
    $('maps').replaceChildren(body);
  }
  async function load() {
    const request = ++serial, selected = region;
    $('refresh').disabled = true; $('status').textContent = '正在读取…';
    try {
      const response = await fetch(new URL(`${selected}/client-parameters.json?t=${Date.now()}`, base), {cache:'no-store'});
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      const {version, build_config: build, map_hashes: maps, netversion: protocol} = data;
      if ([version, build, maps, protocol].some(x => !x || x.region !== selected || x.package !== version.package || x.version_code !== version.version_code || x.package_entries_sha256 !== version.package_entries_sha256)) throw new Error('参数版本不一致');
      if (request !== serial) return;
      $('version').textContent = `${version.version} · build ${version.version_code}`;
      $('package').textContent = version.package;
      currentKey = build.SKY_BUILD_ACCESS_KEY || '';
      $('key').textContent = currentKey || '待解析'; $('copy-key').disabled = !currentKey;
      const tail = protocol.tail5 || protocol.package_tail5 || [];
      $('protocol').textContent = `SV ${protocol.server_version ?? '待解析'} · CV ${protocol.client_version ?? '待解析'} · 后五项 [${tail.map(x => x === null ? '待解析' : x).join(', ')}]${protocol.protocol_complete ? ' · 五项包内解析完成' : ' · 五项未完整解析'}`;
      const origins = (protocol.tail5_sources || []).map((value, index) => `${index + 1}:${value === 'package' ? '包内' : value === 'runtime_required' ? '需运行时' : '未解析'}`).join(' · ');
      $('provenance').textContent = `${protocol.source_note || '字段来自安装包动态解析'} ${origins}`;
      $('links').replaceChildren();
      for (const [file, text] of [['client-parameters.json','客户端接口'],['map-hashes.json','哈希 JSON'],['map-hashes.csv','CSV'],['netversion.json','协议来源']]) {
        const link = document.createElement('a'); link.href = new URL(`${selected}/${file}`,base).href; link.textContent = text; link.target = '_blank'; link.rel = 'noopener'; $('links').append(link);
      }
      rows = maps.maps || []; $('count').textContent = `${rows.length} 张地图 · ${maps.resolved} 张已解析`; filter();
      $('status').textContent = `数据更新时间：${new Date(version.generated_at).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',hour12:false})}（北京时间）`;
    } catch (error) {
      if (request === serial) $('status').textContent = `读取失败：${error.message}，请点刷新重试。`;
    } finally { if (request === serial) $('refresh').disabled = false; }
  }
  document.querySelectorAll('[data-region]').forEach(button => button.addEventListener('click', () => {
    region = button.dataset.region;
    document.querySelectorAll('[data-region]').forEach(x => x.setAttribute('aria-pressed',String(x === button)));
    rows=[]; currentKey=''; $('copy-key').disabled=true; $('maps').replaceChildren();
    ['version','package','key','protocol','provenance','links'].forEach(id => $(id).replaceChildren());
    load();
  }));
  $('refresh').addEventListener('click',load); $('search').addEventListener('input',filter);
  $('copy-key').addEventListener('click',async () => {
    try { await navigator.clipboard.writeText(currentKey); $('status').textContent='已复制当前服 key'; }
    catch { $('status').textContent='复制失败，请选择上方 key 手动复制'; }
  });
  load();
})();

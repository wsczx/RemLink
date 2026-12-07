import axios from "axios";

const PAGE_SIZE = 200;

// 单次请求受 page_size 上限限制
export async function fetchAllPages(url, params = {}) {
  const first = axios.get(url, { params: { ...params, page: 1, page_size: PAGE_SIZE } });
  const resp = await first;
  const data = resp.data && resp.data.data ? resp.data.data : {};
  const all = Array.isArray(data.datas) ? data.datas.slice() : [];
  const count = Number(data.count || all.length);
  const pages = Math.ceil(count / PAGE_SIZE);
  if (pages <= 1) return { ...resp, data: { ...resp.data, data: { ...data, datas: all, count } } };
  const rest = [];
  for (let page = 2; page <= pages; page++) {
    rest.push(axios.get(url, { params: { ...params, page, page_size: PAGE_SIZE } }));
  }
  const results = await Promise.all(rest);
  for (const item of results) {
    const d = item.data && item.data.data ? item.data.data : {};
    if (Array.isArray(d.datas)) all.push(...d.datas);
  }
  return { ...resp, data: { ...resp.data, data: { ...data, datas: all, count } } };
}

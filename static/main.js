// static/main.js

let records = [];
let columns = COLUMNS || [];
const modalEl = document.getElementById('recordModal');
let bsModal = null;

document.addEventListener('DOMContentLoaded', () => {
  // init modal reference
  bsModal = new bootstrap.Modal(modalEl, {keyboard: true});

  // render table head
  renderTableHead();

  // bind buttons
  document.getElementById('btnRefresh').addEventListener('click', fetchData);
  document.getElementById('btnAdd').addEventListener('click', () => openModalForAdd());

  // form submit
  document.getElementById('recordForm').addEventListener('submit', onModalSubmit);

  // initial load
  fetchData();
});

function renderTableHead() {
  const thRow = document.getElementById('tableHead');
  thRow.innerHTML = '';
  for (const col of columns) {
    const th = document.createElement('th');
    th.textContent = col;
    thRow.appendChild(th);
  }
  const thOps = document.createElement('th');
  thOps.textContent = '操作';
  thRow.appendChild(thOps);
}

async function fetchData() {
  try {
    const res = await fetch('/api/data');
    const body = await res.json();
    if (!body.success) {
      alert('获取数据失败');
      return;
    }
    records = body.data || [];
    renderTableBody();
    document.getElementById('tableInfo').textContent = `共 ${records.length} 条`;
  } catch (err) {
    console.error(err);
    alert('请求失败，请检查后端是否运行');
  }
}

function renderTableBody() {
  const tbody = document.getElementById('tableBody');
  tbody.innerHTML = '';
  for (const row of records) {
    const tr = document.createElement('tr');
    for (const col of columns) {
      const td = document.createElement('td');
      const val = row[col] !== undefined && row[col] !== null ? row[col] : '';
      td.textContent = val;
      tr.appendChild(td);
    }
    // ops
    const tdOps = document.createElement('td');
    tdOps.className = 'text-nowrap';
    const btnEdit = document.createElement('button');
    btnEdit.className = 'btn btn-sm btn-outline-primary me-2';
    btnEdit.textContent = '编辑';
    btnEdit.onclick = () => openModalForEdit(row);
    const btnDel = document.createElement('button');
    btnDel.className = 'btn btn-sm btn-outline-danger';
    btnDel.textContent = '删除';
    btnDel.onclick = () => deleteRecord(row);
    tdOps.appendChild(btnEdit);
    tdOps.appendChild(btnDel);
    tr.appendChild(tdOps);

    tbody.appendChild(tr);
  }
}

function openModalForAdd() {
  openModal(null);
}

function openModalForEdit(record) {
  openModal(record);
}

function openModal(record) {
  const title = document.getElementById('modalTitle');
  const formFields = document.getElementById('formFields');
  formFields.innerHTML = '';

  const isEdit = !!record;
  title.textContent = isEdit ? '编辑记录' : '添加记录';

  // For each column, render input (skip id for add as readonly hidden)
  for (const col of columns) {
    // create wrapper
    const div = document.createElement('div');
    div.className = 'col-md-6';
    // label
    const label = document.createElement('label');
    label.className = 'form-label';
    label.textContent = col;
    label.setAttribute('for', `field-${col}`);
    // input
    let input;
    if (col === 'id') {
      // id field hidden and readonly on edit
      input = document.createElement('input');
      input.type = 'text';
      input.className = 'form-control';
      input.id = `field-${col}`;
      input.name = col;
      if (isEdit) {
        input.value = record[col] || '';
        input.readOnly = true;
      } else {
        input.value = '';
        input.readOnly = true;
        input.style.display = 'none';
      }
      // hide wrapper for id when adding
      div.style.display = isEdit ? 'block' : 'none';
    } else {
      input = document.createElement('input');
      input.type = 'text';
      input.className = 'form-control';
      input.id = `field-${col}`;
      input.name = col;
      input.value = isEdit ? (record[col] || '') : '';
    }
    div.appendChild(label);
    div.appendChild(input);
    formFields.appendChild(div);
  }

  // show modal
  bsModal.show();
}

async function onModalSubmit(e) {
  e.preventDefault();
  const form = e.target;
  const formData = new FormData(form);
  // build object
  const obj = {};
  for (const [k, v] of formData.entries()) {
    obj[k] = v;
  }
  // determine whether update or add (has id)
  const isUpdate = !!obj.id && obj.id.trim() !== '';
  try {
    if (isUpdate) {
      const res = await fetch('/api/update', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(obj)
      });
      const body = await res.json();
      if (!body.success) {
        alert('更新失败：' + (body.error || '未知错误'));
        return;
      }
      bsModal.hide();
      fetchData();
    } else {
      // remove id if empty
      delete obj.id;
      const res = await fetch('/api/add', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(obj)
      });
      const body = await res.json();
      if (!body.success) {
        alert('新增失败');
        return;
      }
      bsModal.hide();
      fetchData();
    }
  } catch (err) {
    console.error(err);
    alert('请求失败');
  }
}

async function deleteRecord(record) {
  if (!record || !record.id) {
    alert('无法删除：没有 id');
    return;
  }
  if (!confirm('确认删除该记录？')) return;
  try {
    const res = await fetch('/api/delete', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({id: record.id})
    });
    const body = await res.json();
    if (!body.success) {
      alert('删除失败：' + (body.error || '未知错误'));
      return;
    }
    fetchData();
  } catch (err) {
    console.error(err);
    alert('请求失败');
  }
}

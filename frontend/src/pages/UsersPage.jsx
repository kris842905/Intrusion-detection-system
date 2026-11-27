import React, { useEffect, useState } from 'react';
import { UserPlus } from 'lucide-react';
import { authAPI } from '../services/api';

export default function UsersPage() {
  const [users, setUsers] = useState([]);
  const [form, setForm] = useState({ username: '', email: '', full_name: '', role: 'SECURITY_ANALYST', password: '' });
  const [msg, setMsg] = useState({ type: '', text: '' });

  const loadUsers = async () => {
    const res = await authAPI.listUsers();
    setUsers(res.data.users || []);
  };

  useEffect(() => {
    loadUsers();
  }, []);

  const handleRegister = async (e) => {
    e.preventDefault();
    setMsg({ type: '', text: '' });
    try {
      await authAPI.register(form);
      setForm({ username: '', email: '', full_name: '', role: 'SECURITY_ANALYST', password: '' });
      setMsg({ type: 'success', text: 'User created successfully.' });
      loadUsers();
    } catch (err) {
      setMsg({ type: 'danger', text: err?.response?.data?.error || 'Failed to register user.' });
    }
  };

  const toggleActive = async (u) => {
    try {
      await authAPI.updateUser(u.id, { is_active: !u.is_active });
      loadUsers();
    } catch (err) {
      setMsg({ type: 'danger', text: err?.response?.data?.error || 'Update failed.' });
    }
  };

  const changeRole = async (u, newRole) => {
    try {
      await authAPI.updateUser(u.id, { role: newRole });
      loadUsers();
    } catch (err) {
      setMsg({ type: 'danger', text: err?.response?.data?.error || 'Role update failed.' });
    }
  };

  return (
    <div className="d-flex flex-column gap-4">
      <div>
        <h4 className="fw-bold mb-1">Admin User &amp; Role-Based Access Control</h4>
        <div className="text-secondary small">Administrator-controlled account registration and RBAC role assignment</div>
      </div>

      {msg.text && <div className={`alert alert-${msg.type} py-2 mb-0 small`}>{msg.text}</div>}

      <form onSubmit={handleRegister} className="soc-card">
        <h6 className="fw-bold mb-3 d-flex align-items-center gap-2"><UserPlus size={16} className="text-info" /> Register New SOC User</h6>
        <div className="row g-2">
          <div className="col-md-2"><input className="form-control form-control-sm" placeholder="Username" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required /></div>
          <div className="col-md-3"><input type="email" className="form-control form-control-sm" placeholder="Email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></div>
          <div className="col-md-2"><input className="form-control form-control-sm" placeholder="Full Name" value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} /></div>
          <div className="col-md-2">
            <select className="form-select form-select-sm" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              <option value="ADMIN">ADMIN</option>
              <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
              <option value="VIEWER">VIEWER</option>
            </select>
          </div>
          <div className="col-md-2"><input type="password" className="form-control form-control-sm" placeholder="Strong Password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required /></div>
          <div className="col-md-1"><button type="submit" className="btn btn-sm btn-primary w-100">Add</button></div>
        </div>
      </form>

      <div className="soc-card">
        <div className="table-responsive">
          <table className="soc-table">
            <thead>
              <tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Status</th><th>Last Login</th><th>Toggle</th></tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="font-mono">{u.id}</td>
                  <td className="fw-semibold">{u.username}</td>
                  <td className="small">{u.email}</td>
                  <td>
                    <select className="form-select form-select-sm" style={{ width: 175 }} value={u.role} onChange={(e) => changeRole(u, e.target.value)}>
                      <option value="ADMIN">ADMIN</option>
                      <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
                      <option value="VIEWER">VIEWER</option>
                    </select>
                  </td>
                  <td><span className={`badge text-bg-${u.is_active ? 'success' : 'secondary'}`}>{u.is_active ? 'Active' : 'Disabled'}</span></td>
                  <td className="small text-secondary">{u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}</td>
                  <td>
                    <button className="btn btn-sm btn-outline-warning" onClick={() => toggleActive(u)}>
                      {u.is_active ? 'Disable' : 'Enable'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}


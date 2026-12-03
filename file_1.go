// School App — Secure JSON API for school-app with Go
// Single-file edition. Templates, SQL schema, routing, auth, and security
// all live in this one file. Run with: go run .
package main

import (
    "crypto/rand"
    "crypto/subtle"
    "database/sql"
    "encoding/hex"
    "encoding/json"
    "errors"
    "html/template"
    "log"
    "net"
    "net/http"
    "os"
    "strconv"
    "sync"
    "time"

    mysql "github.com/go-sql-driver/mysql"
    "golang.org/x/crypto/bcrypt"
)

// =====================================================================
// 1. TEMPLATES — embedded as string constants
// =====================================================================

const tplNavbar = `{{define "navbar"}}
<nav class="navbar navbar-expand-lg navbar-dark bg-dark">
  <div class="container">
    <a class="navbar-brand" href="/">School App</a>
    <div class="d-flex gap-2">
      <a href="/create" class="btn btn-outline-light btn-sm">Add Student</a>
      <a href="/api-demo" class="btn btn-outline-light btn-sm">API Demo</a>
      {{if .IsAdmin}}<a href="/users" class="btn btn-outline-light btn-sm">Users</a>{{end}}
      <span class="navbar-text text-white-50 ms-2">{{.Username}} ({{.Role}})</span>
      <a href="/logout" class="btn btn-outline-light btn-sm">Logout</a>
    </div>
  </div>
</nav>
{{end}}`

const tplLogin = `{{define "login.html"}}
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><title>Login</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
<div class="container" style="max-width:420px;margin-top:10vh;">
  <div class="card shadow-sm"><div class="card-body">
    <h3 class="mb-4">Login</h3>
    {{if .Error}}<div class="alert alert-danger">{{.Error}}</div>{{end}}
    <form method="POST" action="/login">
      <div class="mb-3"><label class="form-label">Username</label>
        <input name="username" class="form-control" required autofocus></div>
      <div class="mb-3"><label class="form-label">Password</label>
        <input name="password" type="password" class="form-control" required></div>
      <button class="btn btn-primary w-100">Login</button>
    </form>
  </div></div>
</div>
</body></html>
{{end}}`

const tplIndex = `{{define "index.html"}}
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><title>Students</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
{{template "navbar" .User}}
<div class="container mt-4">
  <div class="card shadow-sm">
    <div class="card-header bg-primary text-white"><h5 class="mb-0">Students</h5></div>
    <div class="card-body">
      <table class="table table-striped align-middle mb-0">
        <thead class="table-dark">
          <tr><th>#</th><th>NIM</th><th>Name</th><th>Major</th><th></th></tr>
        </thead>
        <tbody>
        {{range $i, $s := .Students}}
          <tr>
            <td>{{inc $i}}</td>
            <td>{{$s.NIM}}</td>
            <td>{{$s.Name}}</td>
            <td>{{$s.Major}}</td>
            <td>
              <a href="/edit?id={{$s.ID}}" class="btn btn-warning btn-sm">Edit</a>
              {{if $.User.IsAdmin}}
              <form method="POST" action="/delete" class="d-inline"
                    onsubmit="return confirm('Delete this student?')">
                <input type="hidden" name="csrf" value="{{$.User.CSRF}}">
                <input type="hidden" name="id" value="{{$s.ID}}">
                <button type="submit" class="btn btn-danger btn-sm">Delete</button>
              </form>
              {{end}}
            </td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
  </div>
</div>
</body></html>
{{end}}`

const tplCreate = `{{define "create.html"}}
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><title>Add Student</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
{{template "navbar" .User}}
<div class="container mt-4" style="max-width:600px;">
  <div class="card shadow-sm">
    <div class="card-header bg-success text-white"><h5 class="mb-0">Add Student</h5></div>
    <div class="card-body">
      {{if .Error}}<div class="alert alert-danger">{{.Error}}</div>{{end}}
      <form method="POST" action="/create">
        <input type="hidden" name="csrf" value="{{.User.CSRF}}">
        <div class="mb-3"><label class="form-label">NIM</label>
          <input name="nim" class="form-control" value="{{.Form.NIM}}" required></div>
        <div class="mb-3"><label class="form-label">Name</label>
          <input name="name" class="form-control" value="{{.Form.Name}}" required></div>
        <div class="mb-3"><label class="form-label">Major</label>
          <select name="major_id" class="form-select" required>
            <option value="">-- choose --</option>
            {{range .Majors}}<option value="{{.ID}}" {{if eq .ID $.Form.MajorID}}selected{{end}}>{{.Name}}</option>{{end}}
          </select></div>
        <button class="btn btn-success">Save</button>
        <a href="/" class="btn btn-secondary">Cancel</a>
      </form>
    </div>
  </div>
</div>
</body></html>
{{end}}`

const tplEdit = `{{define "edit.html"}}
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><title>Edit Student</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
{{template "navbar" .User}}
<div class="container mt-4" style="max-width:600px;">
  <div class="card shadow-sm">
    <div class="card-header bg-warning"><h5 class="mb-0">Edit Student</h5></div>
    <div class="card-body">
      {{if .Error}}<div class="alert alert-danger">{{.Error}}</div>{{end}}
      <form method="POST" action="/edit?id={{.Student.ID}}">
        <input type="hidden" name="csrf" value="{{.User.CSRF}}">
        <div class="mb-3"><label class="form-label">NIM</label>
          <input name="nim" class="form-control" value="{{.Form.NIM}}" required></div>
        <div class="mb-3"><label class="form-label">Name</label>
          <input name="name" class="form-control" value="{{.Form.Name}}" required></div>
        <div class="mb-3"><label class="form-label">Major</label>
          <select name="major_id" class="form-select" required>
            {{range .Majors}}<option value="{{.ID}}" {{if eq .ID $.Form.MajorID}}selected{{end}}>{{.Name}}</option>{{end}}
          </select></div>
        <button class="btn btn-warning">Update</button>
        <a href="/" class="btn btn-secondary">Cancel</a>
      </form>
    </div>
  </div>
</div>
</body></html>
{{end}}`

const tplUsers = `{{define "users.html"}}
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><title>Users</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
{{template "navbar" .User}}
<div class="container mt-4">
  <div class="row g-4">
    <div class="col-md-5">
      <div class="card shadow-sm">
        <div class="card-header bg-primary text-white"><h5 class="mb-0">Add User</h5></div>
        <div class="card-body">
          {{if .Error}}<div class="alert alert-danger">{{.Error}}</div>{{end}}
          <form method="POST" action="/users">
            <input type="hidden" name="csrf" value="{{.User.CSRF}}">
            <div class="mb-3"><label class="form-label">Username</label>
              <input name="username" class="form-control" required></div>
            <div class="mb-3"><label class="form-label">Password</label>
              <input name="password" type="password" class="form-control" required></div>
            <div class="mb-3"><label class="form-label">Role</label>
              <select name="role" class="form-select">
                <option value="staff">staff</option><option value="admin">admin</option>
              </select></div>
            <button class="btn btn-primary">Create</button>
          </form>
        </div>
      </div>
    </div>
    <div class="col-md-7">
      <div class="card shadow-sm">
        <div class="card-header bg-dark text-white"><h5 class="mb-0">Existing Users</h5></div>
        <div class="card-body">
          <table class="table table-striped mb-0">
            <thead><tr><th>Username</th><th>Role</th></tr></thead>
            <tbody>{{range .Users}}<tr><td>{{.Username}}</td><td>{{.Role}}</td></tr>{{end}}</tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</div>
</body></html>
{{end}}`

const tplAPI = `{{define "api.html"}}
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>API Demo</title>
  <meta name="csrf-token" content="{{.User.CSRF}}">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
{{template "navbar" .User}}
<div class="container mt-4">
  <div id="message" class="alert d-none"></div>
  <div class="row g-4">
    <div class="col-md-4">
      <div class="card shadow-sm">
        <div class="card-header bg-success text-white"><h5 class="mb-0">Add via API</h5></div>
        <div class="card-body">
          <form id="addForm">
            <div class="mb-3"><label class="form-label">NIM</label>
              <input type="text" class="form-control" id="nim" required></div>
            <div class="mb-3"><label class="form-label">Name</label>
              <input type="text" class="form-control" id="name" required></div>
            <div class="mb-3"><label class="form-label">Major</label>
              <select class="form-select" id="major" required></select></div>
            <div class="d-grid">
              <button type="submit" class="btn btn-success">POST /api/students</button>
            </div>
          </form>
        </div>
      </div>
    </div>
    <div class="col-md-8">
      <div class="card shadow-sm">
        <div class="card-header bg-primary text-white"><h5 class="mb-0">GET /api/students</h5></div>
        <div class="card-body">
          <table class="table table-bordered table-striped align-middle mb-0">
            <thead class="table-dark">
              <tr><th>ID</th><th>NIM</th><th>Name</th><th>Major</th><th></th></tr>
            </thead>
            <tbody id="rows"></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</div>
<script>
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  async function api(method, url, body) {
    const res = await fetch(url, {
      method,
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = res.status === 204 ? null : await res.json();
    if (!res.ok) throw new Error(res.status + " " + data.error);
    return data;
  }
  function show(text, ok) {
    const box = document.getElementById("message");
    box.textContent = text;
    box.className = "alert " + (ok ? "alert-success" : "alert-danger");
  }
  function cell(tr, text) {
    const td = document.createElement("td");
    td.textContent = text;
    tr.appendChild(td);
  }
  async function loadStudents() {
    const students = await api("GET", "/api/students");
    const tbody = document.getElementById("rows");
    tbody.replaceChildren();
    for (const s of students) {
      const tr = document.createElement("tr");
      cell(tr, s.id); cell(tr, s.nim); cell(tr, s.name); cell(tr, s.major);
      const td = document.createElement("td");
      const btn = document.createElement("button");
      btn.className = "btn btn-danger btn-sm";
      btn.textContent = "DELETE";
      btn.onclick = () => removeStudent(s.id);
      td.appendChild(btn);
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }
  async function removeStudent(id) {
    try {
      await api("DELETE", "/api/students/" + id);
      show("Deleted student " + id + " (204 No Content).", true);
      loadStudents();
    } catch (e) { show(e.message, false); }
  }
  async function loadMajors() {
    const majors = await api("GET", "/api/majors");
    const select = document.getElementById("major");
    for (const m of majors) select.add(new Option(m.name, m.id));
  }
  document.getElementById("addForm").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const created = await api("POST", "/api/students", {
        nim: document.getElementById("nim").value,
        name: document.getElementById("name").value,
        major_id: Number(document.getElementById("major").value),
      });
      show("Created student " + created.id + " (201 Created).", true);
      e.target.reset(); loadStudents();
    } catch (err) { show(err.message, false); }
  };
  loadMajors(); loadStudents();
</script>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body></html>
{{end}}`

var tpl = template.Must(template.New("").Funcs(template.FuncMap{
    "inc": func(i int) int { return i + 1 },
}).Parse(tplNavbar + tplLogin + tplIndex + tplCreate + tplEdit + tplUsers + tplAPI))

// =====================================================================
// 2. DATABASE — auto-init schema + seed admin
// =====================================================================

var db *sql.DB

var schemaStatements = []string{
    `CREATE TABLE IF NOT EXISTS majors (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(100) NOT NULL UNIQUE
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS students (
        id INT AUTO_INCREMENT PRIMARY KEY,
        nim VARCHAR(20) NOT NULL UNIQUE,
        name VARCHAR(100) NOT NULL,
        major_id INT NOT NULL,
        CONSTRAINT fk_student_major FOREIGN KEY (major_id)
            REFERENCES majors(id) ON UPDATE CASCADE
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(50) NOT NULL UNIQUE,
        password VARCHAR(100) NOT NULL,
        role ENUM('admin','staff') NOT NULL DEFAULT 'staff'
    ) ENGINE=InnoDB`,
    `INSERT IGNORE INTO majors (id, name) VALUES
        (1,'Informatics'),(2,'Information Systems'),(3,'Computer Engineering')`,
    `INSERT IGNORE INTO students (id, nim, name, major_id) VALUES
        (1,'2301001','Andi Wijaya',1),
        (2,'2301002','Siti Rahma',2),
        (3,'2301003','Budi Santoso',1),
        (4,'2301004','Dewi Lestari',3)`,
}

// connectDB opens MySQL, creates db_school if missing, migrates, and seeds admin.
func connectDB() {
    dsn := os.Getenv("DB_DSN")
    if dsn == "" {
        dsn = "root:@tcp(127.0.0.1:3306)/db_school?parseTime=true"
    }
    var err error
    db, err = sql.Open("mysql", dsn)
    if err != nil {
        log.Fatalf("open db: %v", err)
    }

    if err := db.Ping(); err != nil {
        log.Printf("Initial connect failed (%v); attempting to create database...", err)
        adminDSN := os.Getenv("DB_ADMIN_DSN")
        if adminDSN == "" {
            adminDSN = "root:@tcp(127.0.0.1:3306)/"
        }
        adb, err2 := sql.Open("mysql", adminDSN)
        if err2 != nil {
            log.Fatalf("open admin db: %v", err2)
        }
        if _, err := adb.Exec(`CREATE DATABASE IF NOT EXISTS db_school
            CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`); err != nil {
            adb.Close()
            log.Fatalf("create database: %v", err)
        }
        adb.Close()
        if err := db.Ping(); err != nil {
            log.Fatalf("still cannot connect: %v", err)
        }
    }

    for _, stmt := range schemaStatements {
        if _, err := db.Exec(stmt); err != nil {
            log.Fatalf("migrate: %v", err)
        }
    }
    log.Println("Database ready")

    var count int
    if err := db.QueryRow("SELECT COUNT(*) FROM users WHERE username = 'admin'").Scan(&count); err == nil && count == 0 {
        hash, _ := bcrypt.GenerateFromPassword([]byte("admin123"), bcrypt.DefaultCost)
        if _, err := db.Exec("INSERT INTO users (username, password, role) VALUES ('admin', ?, 'admin')", string(hash)); err != nil {
            log.Printf("warn: seed admin: %v", err)
        } else {
            log.Println("Seeded admin / admin123")
        }
    }
}

// =====================================================================
// 3. AUTH — sessions, CSRF, idle timeout
// =====================================================================

type Session struct {
    UserID   int
    Username string
    Role     string
    CSRF     string
    Expires  time.Time
}

func (s Session) IsAdmin() bool { return s.Role == "admin" }

const cookieName = "school_session"

var (
    sessions   = map[string]Session{}
    sessionsMu sync.RWMutex

    sessionTTL    = 30 * time.Minute
    secureCookies = os.Getenv("SECURE_COOKIES") == "1"
)

func newToken() string {
    b := make([]byte, 32)
    if _, err := rand.Read(b); err != nil {
        panic(err)
    }
    return hex.EncodeToString(b)
}

func startSession(w http.ResponseWriter, s Session) Session {
    token := newToken()
    s.CSRF = newToken()
    s.Expires = time.Now().Add(sessionTTL)

    sessionsMu.Lock()
    sessions[token] = s
    sessionsMu.Unlock()

    http.SetCookie(w, &http.Cookie{
        Name: cookieName, Value: token, Path: "/",
        HttpOnly: true, Secure: secureCookies,
        SameSite: http.SameSiteLaxMode,
    })
    return s
}

func currentSession(r *http.Request) (Session, bool) {
    c, err := r.Cookie(cookieName)
    if err != nil {
        return Session{}, false
    }
    sessionsMu.Lock()
    defer sessionsMu.Unlock()
    s, ok := sessions[c.Value]
    if !ok {
        return Session{}, false
    }
    if time.Now().After(s.Expires) {
        delete(sessions, c.Value)
        return Session{}, false
    }
    s.Expires = time.Now().Add(sessionTTL)
    sessions[c.Value] = s
    return s, true
}

func endSession(w http.ResponseWriter, r *http.Request) {
    if c, err := r.Cookie(cookieName); err == nil {
        sessionsMu.Lock()
        delete(sessions, c.Value)
        sessionsMu.Unlock()
    }
    http.SetCookie(w, &http.Cookie{
        Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
    })
}

func cleanupSessions() {
    for range time.Tick(time.Minute) {
        now := time.Now()
        sessionsMu.Lock()
        for token, s := range sessions {
            if now.After(s.Expires) {
                delete(sessions, token)
            }
        }
        sessionsMu.Unlock()
    }
}

func csrfOK(r *http.Request, s Session) bool {
    switch r.Method {
    case http.MethodGet, http.MethodHead, http.MethodOptions:
        return true
    }
    token := r.Header.Get("X-CSRF-Token")
    if token == "" {
        token = r.PostFormValue("csrf")
    }
    return subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) == 1
}

type protectedHandler func(w http.ResponseWriter, r *http.Request, s Session)

func requireLogin(next protectedHandler) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        s, ok := currentSession(r)
        if !ok {
            http.Redirect(w, r, "/login", http.StatusSeeOther)
            return
        }
        if !csrfOK(r, s) {
            http.Error(w, "403 - Invalid or missing CSRF token.", http.StatusForbidden)
            return
        }
        next(w, r, s)
    }
}

func requireAdmin(next protectedHandler) http.HandlerFunc {
    return requireLogin(func(w http.ResponseWriter, r *http.Request, s Session) {
        if !s.IsAdmin() {
            http.Error(w, "403 - Admins only.", http.StatusForbidden)
            return
        }
        next(w, r, s)
    })
}

// =====================================================================
// 4. SECURITY — rate limiter + headers + body limit
// =====================================================================

type limiter struct {
    mu     sync.Mutex
    fails  map[string][]time.Time
    max    int
    window time.Duration
}

func newLimiter(max int, window time.Duration) *limiter {
    return &limiter{fails: map[string][]time.Time{}, max: max, window: window}
}
func (l *limiter) recent(key string, now time.Time) []time.Time {
    var keep []time.Time
    for _, t := range l.fails[key] {
        if now.Sub(t) < l.window {
            keep = append(keep, t)
        }
    }
    if len(keep) == 0 {
        delete(l.fails, key)
    } else {
        l.fails[key] = keep
    }
    return keep
}
func (l *limiter) blocked(key string) time.Duration {
    l.mu.Lock()
    defer l.mu.Unlock()
    now := time.Now()
    list := l.recent(key, now)
    if len(list) < l.max {
        return 0
    }
    return list[0].Add(l.window).Sub(now)
}
func (l *limiter) fail(key string) {
    l.mu.Lock()
    defer l.mu.Unlock()
    l.fails[key] = append(l.fails[key], time.Now())
}
func (l *limiter) reset(key string) {
    l.mu.Lock()
    defer l.mu.Unlock()
    delete(l.fails, key)
}

var loginLimiter = newLimiter(5, time.Minute)

func clientIP(r *http.Request) string {
    host, _, err := net.SplitHostPort(r.RemoteAddr)
    if err != nil {
        return r.RemoteAddr
    }
    return host
}

func securityHeaders(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        h := w.Header()
        h.Set("X-Content-Type-Options", "nosniff")
        h.Set("X-Frame-Options", "DENY")
        h.Set("Referrer-Policy", "same-origin")
        h.Set("Content-Security-Policy",
            "default-src 'self'; "+
                "script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "+
                "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "+
                "frame-ancestors 'none'")
        next.ServeHTTP(w, r)
    })
}

func limitBody(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
        next.ServeHTTP(w, r)
    })
}

// =====================================================================
// 5. HTML HANDLERS — auth, students, users
// =====================================================================

type LoginPage struct{ Error string }
type IndexPage struct {
    User     Session
    Students []Student
}
type FormPage struct {
    User    Session
    Student Student
    Form    StudentForm
    Majors  []Major
    Error   string
}
type UsersPage struct {
    User  Session
    Users []User
    Error string
}

type Student struct {
    ID      int
    NIM     string
    Name    string
    MajorID int
    Major   string
}
type StudentForm struct {
    NIM     string
    Name    string
    MajorID int
}
type Major struct{ ID int; Name string }
type User struct {
    ID       int
    Username string
    Role     string
}

const studentSelect = `
SELECT s.id, s.nim, s.name, s.major_id, m.name
FROM students s
JOIN majors m ON s.major_id = m.id`

func mysqlErrNo(err error) uint16 {
    var me *mysql.MySQLError
    if errors.As(err, &me) {
        return me.Number
    }
    return 0
}

func saveError(err error) string {
    switch mysqlErrNo(err) {
    case 1452:
        return "That major does not exist."
    case 1062:
        return "That NIM is already used."
    }
    log.Println(err)
    return "Could not save the student."
}

func atoiSafe(s string) int {
    n, _ := strconv.Atoi(s)
    return n
}

func listMajors() ([]Major, error) {
    rows, err := db.Query("SELECT id, name FROM majors ORDER BY name")
    if err != nil {
        return nil, err
    }
    defer rows.Close()
    var list []Major
    for rows.Next() {
        var m Major
        if err := rows.Scan(&m.ID, &m.Name); err != nil {
            return nil, err
        }
        list = append(list, m)
    }
    return list, nil
}

func validateStudent(f StudentForm) string {
    if f.NIM == "" {
        return "NIM is required."
    }
    if _, err := strconv.Atoi(f.NIM); err != nil {
        return "NIM must be a valid number!"
    }
    if f.Name == "" {
        return "Name is required."
    }
    if f.MajorID <= 0 {
        return "Please choose a major."
    }
    return ""
}

func authenticate(username, password string) (s Session, ok bool, err error) {
    var hash string
    err = db.QueryRow(
        "SELECT id, username, password, role FROM users WHERE username = ?",
        username).Scan(&s.UserID, &s.Username, &hash, &s.Role)
    if errors.Is(err, sql.ErrNoRows) {
        return Session{}, false, nil
    }
    if err != nil {
        return Session{}, false, err
    }
    if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
        return Session{}, false, nil
    }
    return s, true, nil
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
    if _, ok := currentSession(r); ok {
        http.Redirect(w, r, "/", http.StatusSeeOther)
        return
    }
    page := LoginPage{}
    if r.Method == http.MethodPost {
        ip := clientIP(r)
        if wait := loginLimiter.blocked(ip); wait > 0 {
            w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
            page.Error = "Too many failed attempts. Please wait a minute and try again."
            tpl.ExecuteTemplate(w, "login.html", page)
            return
        }
        s, ok, err := authenticate(r.FormValue("username"), r.FormValue("password"))
        if err != nil {
            log.Println(err)
            http.Error(w, "Server error", http.StatusInternalServerError)
            return
        }
        if ok {
            loginLimiter.reset(ip)
            startSession(w, s)
            http.Redirect(w, r, "/", http.StatusSeeOther)
            return
        }
        loginLimiter.fail(ip)
        page.Error = "Incorrect username or password."
    }
    tpl.ExecuteTemplate(w, "login.html", page)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
    endSession(w, r)
    http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func indexHandler(w http.ResponseWriter, r *http.Request, s Session) {
    rows, err := db.Query(studentSelect + " ORDER BY s.id")
    if err != nil {
        log.Println(err)
        http.Error(w, "Server error", http.StatusInternalServerError)
        return
    }
    defer rows.Close()
    var list []Student
    for rows.Next() {
        var st Student
        if err := rows.Scan(&st.ID, &st.NIM, &st.Name, &st.MajorID, &st.Major); err != nil {
            log.Println(err)
            http.Error(w, "Server error", http.StatusInternalServerError)
            return
        }
        list = append(list, st)
    }
    tpl.ExecuteTemplate(w, "index.html", IndexPage{User: s, Students: list})
}

func createHandler(w http.ResponseWriter, r *http.Request, s Session) {
    majors, err := listMajors()
    if err != nil {
        log.Println(err)
        http.Error(w, "Server error", http.StatusInternalServerError)
        return
    }
    page := FormPage{User: s, Majors: majors}
    if r.Method == http.MethodPost {
        form := StudentForm{
            NIM:     r.PostFormValue("nim"),
            Name:    r.PostFormValue("name"),
            MajorID: atoiSafe(r.PostFormValue("major_id")),
        }
        page.Form = form
        if msg := validateStudent(form); msg != "" {
            page.Error = msg
            tpl.ExecuteTemplate(w, "create.html", page)
            return
        }
        if _, err := db.Exec("INSERT INTO students (nim, name, major_id) VALUES (?, ?, ?)",
            form.NIM, form.Name, form.MajorID); err != nil {
            page.Error = saveError(err)
            tpl.ExecuteTemplate(w, "create.html", page)
            return
        }
        http.Redirect(w, r, "/", http.StatusSeeOther)
        return
    }
    tpl.ExecuteTemplate(w, "create.html", page)
}

func editHandler(w http.ResponseWriter, r *http.Request, s Session) {
    id, _ := strconv.Atoi(r.URL.Query().Get("id"))
    majors, err := listMajors()
    if err != nil {
        log.Println(err)
        http.Error(w, "Server error", http.StatusInternalServerError)
        return
    }
    var stRow Student
    err = db.QueryRow(studentSelect+" WHERE s.id = ?", id).
        Scan(&stRow.ID, &stRow.NIM, &stRow.Name, &stRow.MajorID, &stRow.Major)
    if errors.Is(err, sql.ErrNoRows) {
        http.NotFound(w, r)
        return
    } else if err != nil {
        log.Println(err)
        http.Error(w, "Server error", http.StatusInternalServerError)
        return
    }
    page := FormPage{
        User:    s,
        Majors:  majors,
        Student: stRow,
        Form:    StudentForm{NIM: stRow.NIM, Name: stRow.Name, MajorID: stRow.MajorID},
    }
    if r.Method == http.MethodPost {
        form := StudentForm{
            NIM:     r.PostFormValue("nim"),
            Name:    r.PostFormValue("name"),
            MajorID: atoiSafe(r.PostFormValue("major_id")),
        }
        page.Form = form
        if msg := validateStudent(form); msg != "" {
            page.Error = msg
            tpl.ExecuteTemplate(w, "edit.html", page)
            return
        }
        if _, err := db.Exec("UPDATE students SET nim = ?, name = ?, major_id = ? WHERE id = ?",
            form.NIM, form.Name, form.MajorID, id); err != nil {
            page.Error = saveError(err)
            tpl.ExecuteTemplate(w, "edit.html", page)
            return
        }
        http.Redirect(w, r, "/", http.StatusSeeOther)
        return
    }
    tpl.ExecuteTemplate(w, "edit.html", page)
}

// POST-only now.
func deleteHandler(w http.ResponseWriter, r *http.Request, s Session) {
    id := atoiSafe(r.PostFormValue("id"))
    if id <= 0 {
        http.Error(w, "Bad request", http.StatusBadRequest)
        return
    }
    if _, err := db.Exec("DELETE FROM students WHERE id = ?", id); err != nil {
        log.Println(err)
        http.Error(w, "Server error", http.StatusInternalServerError)
        return
    }
    http.Redirect(w, r, "/", http.StatusSeeOther)
}

func usersHandler(w http.ResponseWriter, r *http.Request, s Session) {
    page := UsersPage{User: s}
    if r.Method == http.MethodPost {
        username := r.PostFormValue("username")
        password := r.PostFormValue("password")
        role := r.PostFormValue("role")
        if role != "admin" && role != "staff" {
            role = "staff"
        }
        if username == "" || password == "" {
            page.Error = "Username and password are required."
        } else {
            hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
            if err != nil {
                log.Println(err)
                page.Error = "Server error."
            } else if _, err := db.Exec(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                username, string(hash), role); err != nil {
                page.Error = "Could not create user (maybe the username exists)."
            }
        }
    }
    rows, err := db.Query("SELECT id, username, role FROM users ORDER BY username")
    if err != nil {
        log.Println(err)
        http.Error(w, "Server error", http.StatusInternalServerError)
        return
    }
    defer rows.Close()
    for rows.Next() {
        var u User
        if err := rows.Scan(&u.ID, &u.Username, &u.Role); err != nil {
            log.Println(err)
            http.Error(w, "Server error", http.StatusInternalServerError)
            return
        }
        page.Users = append(page.Users, u)
    }
    tpl.ExecuteTemplate(w, "users.html", page)
}

// =====================================================================
// 6. JSON API
// =====================================================================

type StudentJSON struct {
    ID      int    `json:"id"`
    NIM     string `json:"nim"`
    Name    string `json:"name"`
    MajorID int    `json:"major_id"`
    Major   string `json:"major"`
}
type MajorJSON struct {
    ID   int    `json:"id"`
    Name string `json:"name"`
}
type MeJSON struct {
    ID        int    `json:"id"`
    Username  string `json:"username"`
    Role      string `json:"role"`
    CSRFToken string `json:"csrf_token"`
}
type APIPage struct{ User Session }

func writeJSON(w http.ResponseWriter, status int, v any) {
    w.Header().Set("Content-Type", "application/json; charset=utf-8")
    w.WriteHeader(status)
    json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
    writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
    dec := json.NewDecoder(r.Body)
    dec.DisallowUnknownFields()
    if err := dec.Decode(dst); err != nil {
        var tooBig *http.MaxBytesError
        if errors.As(err, &tooBig) {
            writeError(w, http.StatusRequestEntityTooLarge, "Request body is too large.")
            return false
        }
        writeError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
        return false
    }
    return true
}

func pathID(r *http.Request) (int, bool) {
    id, err := strconv.Atoi(r.PathValue("id"))
    return id, err == nil && id > 0
}

func apiRequireLogin(next protectedHandler) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        s, ok := currentSession(r)
        if !ok {
            writeError(w, http.StatusUnauthorized, "Login required.")
            return
        }
        if !csrfOK(r, s) {
            writeError(w, http.StatusForbidden, "Invalid or missing CSRF token.")
            return
        }
        next(w, r, s)
    }
}

func apiRequireAdmin(next protectedHandler) http.HandlerFunc {
    return apiRequireLogin(func(w http.ResponseWriter, r *http.Request, s Session) {
        if !s.IsAdmin() {
            writeError(w, http.StatusForbidden, "Admins only.")
            return
        }
        next(w, r, s)
    })
}

func meOf(s Session) MeJSON {
    return MeJSON{ID: s.UserID, Username: s.Username, Role: s.Role, CSRFToken: s.CSRF}
}

func apiLoginHandler(w http.ResponseWriter, r *http.Request) {
    ip := clientIP(r)
    if wait := loginLimiter.blocked(ip); wait > 0 {
        w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
        writeError(w, http.StatusTooManyRequests, "Too many failed attempts. Try again later.")
        return
    }
    var in struct {
        Username string `json:"username"`
        Password string `json:"password"`
    }
    if !readJSON(w, r, &in) {
        return
    }
    s, ok, err := authenticate(in.Username, in.Password)
    if err != nil {
        log.Println(err)
        writeError(w, http.StatusInternalServerError, "Server error.")
        return
    }
    if !ok {
        loginLimiter.fail(ip)
        writeError(w, http.StatusUnauthorized, "Incorrect username or password.")
        return
    }
    loginLimiter.reset(ip)
    s = startSession(w, s)
    writeJSON(w, http.StatusOK, meOf(s))
}

func apiMeHandler(w http.ResponseWriter, r *http.Request, s Session) {
    writeJSON(w, http.StatusOK, meOf(s))
}

func apiLogoutHandler(w http.ResponseWriter, r *http.Request, s Session) {
    endSession(w, r)
    w.WriteHeader(http.StatusNoContent)
}

func getStudentJSON(id int) (StudentJSON, error) {
    var st StudentJSON
    err := db.QueryRow(studentSelect+" WHERE s.id = ?", id).
        Scan(&st.ID, &st.NIM, &st.Name, &st.MajorID, &st.Major)
    return st, err
}

func apiListStudents(w http.ResponseWriter, r *http.Request, s Session) {
    rows, err := db.Query(studentSelect + " ORDER BY s.id")
    if err != nil {
        log.Println(err)
        writeError(w, http.StatusInternalServerError, "Server error.")
        return
    }
    defer rows.Close()
    list := []StudentJSON{}
    for rows.Next() {
        var st StudentJSON
        if err := rows.Scan(&st.ID, &st.NIM, &st.Name, &st.MajorID, &st.Major); err != nil {
            log.Println(err)
            writeError(w, http.StatusInternalServerError, "Server error.")
            return
        }
        list = append(list, st)
    }
    writeJSON(w, http.StatusOK, list)
}

func apiGetStudent(w http.ResponseWriter, r *http.Request, s Session) {
    id, ok := pathID(r)
    if !ok {
        writeError(w, http.StatusBadRequest, "The id must be a positive number.")
        return
    }
    st, err := getStudentJSON(id)
    if errors.Is(err, sql.ErrNoRows) {
        writeError(w, http.StatusNotFound, "Student not found.")
        return
    } else if err != nil {
        log.Println(err)
        writeError(w, http.StatusInternalServerError, "Server error.")
        return
    }
    writeJSON(w, http.StatusOK, st)
}

func apiListMajors(w http.ResponseWriter, r *http.Request, s Session) {
    majors, err := listMajors()
    if err != nil {
        log.Println(err)
        writeError(w, http.StatusInternalServer

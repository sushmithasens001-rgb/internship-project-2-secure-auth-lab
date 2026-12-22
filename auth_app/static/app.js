(() => {
  "use strict";

  const showAlert = (el, message, kind = "error") => {
    if (!el) return;
    el.textContent = message;
    el.className = `alert visible alert-${kind}`;
  };

  const clearAlert = (el) => {
    if (!el) return;
    el.textContent = "";
    el.className = "alert";
  };

  const clearFieldErrors = (form) => {
    if (!form) return;
    form.querySelectorAll(".field-error").forEach((node) => {
      node.textContent = "";
    });
    form.querySelectorAll("input").forEach((input) => {
      input.removeAttribute("aria-invalid");
    });
  };

  const applyFieldErrors = (form, fields) => {
    if (!form || !fields) return;
    Object.entries(fields).forEach(([name, msg]) => {
      const errorNode = form.querySelector(`[data-error-for="${name}"]`);
      const inputNode = form.querySelector(`[name="${name}"]`);
      if (errorNode) errorNode.textContent = msg;
      if (inputNode) inputNode.setAttribute("aria-invalid", "true");
    });
  };

  // Login form handler
  const loginForm = document.getElementById("login-form");
  if (loginForm) {
    const alertBox = document.getElementById("login-alert");
    const submitBtn = document.getElementById("login-submit");

    loginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      clearAlert(alertBox);
      clearFieldErrors(loginForm);

      const email = loginForm.email.value;
      const password = loginForm.password.value;

      submitBtn.disabled = true;
      submitBtn.textContent = "Signing in…";

      try {
        const res = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({ email, password }),
        });
        const data = await res.json().catch(() => ({}));

        if (res.ok) {
          window.location.assign("/dashboard");
          return;
        }
        if (res.status === 429) {
          const retryAfter = res.headers.get("Retry-After");
          const suffix = retryAfter ? ` Retry after ${retryAfter} seconds.` : "";
          showAlert(alertBox, `${data.error || "Too many attempts."}${suffix}`, "warning");
        } else if (res.status === 400 && data.fields) {
          applyFieldErrors(loginForm, data.fields);
          showAlert(alertBox, data.error || "Please check your input.", "error");
        } else {
          showAlert(alertBox, data.error || "Invalid email or password.", "error");
        }
      } catch (_err) {
        showAlert(alertBox, "Unable to reach the local authentication service.", "error");
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Sign in";
      }
    });
  }

  // Registration form handler
  const registerForm = document.getElementById("register-form");
  if (registerForm) {
    const alertBox = document.getElementById("register-alert");
    const submitBtn = document.getElementById("register-submit");

    registerForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      clearAlert(alertBox);
      clearFieldErrors(registerForm);

      const payload = {
        full_name: registerForm.full_name.value,
        email: registerForm.email.value,
        password: registerForm.password.value,
      };

      submitBtn.disabled = true;
      submitBtn.textContent = "Creating account…";

      try {
        const res = await fetch("/api/auth/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify(payload),
        });
        const data = await res.json().catch(() => ({}));

        if (res.status === 201) {
          showAlert(alertBox, "Account created securely with bcrypt hashing. You can now sign in.", "success");
          registerForm.reset();
        } else if (res.status === 400 && data.fields) {
          applyFieldErrors(registerForm, data.fields);
          showAlert(alertBox, data.error || "Please correct the highlighted fields.", "error");
        } else if (res.status === 429) {
          showAlert(alertBox, data.error || "Too many registration attempts.", "warning");
        } else {
          showAlert(alertBox, data.error || "Unable to complete registration.", "error");
        }
      } catch (_err) {
        showAlert(alertBox, "Unable to reach the local authentication service.", "error");
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Create account";
      }
    });
  }

  // Dashboard loader & logout handler
  const dashboardRoot = document.getElementById("dashboard-root");
  if (dashboardRoot) {
    let csrfToken = "";
    let remainingSeconds = 0;
    let countdownTimer = null;

    const emailEl = document.getElementById("session-email");
    const roleEl = document.getElementById("session-role");
    const expiryEl = document.getElementById("session-countdown");
    const expiryTimeEl = document.getElementById("session-expires-at");
    const eventsBody = document.getElementById("audit-events-body");
    const logoutBtn = document.getElementById("logout-btn");
    const dashAlert = document.getElementById("dashboard-alert");

    const formatDuration = (totalSeconds) => {
      const safe = Math.max(0, Math.floor(totalSeconds));
      const mins = Math.floor(safe / 60);
      const secs = safe % 60;
      return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
    };

    const startCountdown = () => {
      if (countdownTimer) clearInterval(countdownTimer);
      expiryEl.textContent = formatDuration(remainingSeconds);
      countdownTimer = setInterval(() => {
        remainingSeconds -= 1;
        expiryEl.textContent = formatDuration(remainingSeconds);
        if (remainingSeconds <= 0) {
          clearInterval(countdownTimer);
          window.location.assign("/login");
        }
      }, 1000);
    };

    const outcomeClass = (outcome) => {
      if (outcome === "success") return "status-success";
      if (outcome === "failure" || outcome === "csrf_rejected") return "status-failure";
      return "status-info";
    };

    const loadDashboard = async () => {
      try {
        const [meRes, evRes] = await Promise.all([
          fetch("/api/auth/me", { credentials: "same-origin" }),
          fetch("/api/auth/events", { credentials: "same-origin" }),
        ]);

        if (meRes.status === 401) {
          window.location.assign("/login");
          return;
        }

        const meData = await meRes.json();
        csrfToken = meData.session.csrf_token;
        remainingSeconds = meData.session.remaining_seconds;

        emailEl.textContent = meData.user.email;
        roleEl.textContent = meData.user.role;
        const expDate = new Date(meData.session.expires_at * 1000);
        expiryTimeEl.textContent = `Expires ${expDate.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
        startCountdown();

        if (evRes.ok) {
          const evData = await evRes.json();
          eventsBody.textContent = "";
          if (!evData.events || evData.events.length === 0) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 4;
            td.textContent = "No authentication events recorded yet.";
            tr.appendChild(td);
            eventsBody.appendChild(tr);
          } else {
            evData.events.forEach((ev) => {
              const tr = document.createElement("tr");

              const tdTime = document.createElement("td");
              tdTime.className = "mono";
              tdTime.textContent = ev.event_time;

              const tdType = document.createElement("td");
              tdType.textContent = ev.event_type;

              const tdOutcome = document.createElement("td");
              const pill = document.createElement("span");
              pill.className = `status-pill ${outcomeClass(ev.outcome)}`;
              pill.textContent = ev.outcome;
              tdOutcome.appendChild(pill);

              const tdDetail = document.createElement("td");
              tdDetail.textContent = ev.detail || "—";

              tr.append(tdTime, tdType, tdOutcome, tdDetail);
              eventsBody.appendChild(tr);
            });
          }
        }
      } catch (_err) {
        showAlert(dashAlert, "Unable to refresh session state.", "error");
      }
    };

    if (logoutBtn) {
      logoutBtn.addEventListener("click", async () => {
        logoutBtn.disabled = true;
        try {
          const res = await fetch("/api/auth/logout", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "X-CSRF-Token": csrfToken,
            },
          });
          if (res.ok) {
            window.location.assign("/login");
          } else {
            const data = await res.json().catch(() => ({}));
            showAlert(dashAlert, data.error || "Sign out failed.", "error");
            logoutBtn.disabled = false;
          }
        } catch (_err) {
          showAlert(dashAlert, "Unable to contact authentication service.", "error");
          logoutBtn.disabled = false;
        }
      });
    }

    loadDashboard();
  }
})();

/* PC가 꺼져 있을 때 서버가 Claude API로 답하기(2026-12-24). 유료라서 보낼 때마다 묻는다(2026-12-27 사용자 결정). 서버: exam-maker/worker/src/svc/rc/rcapi.js
   index.html 이 부르는 것: refresh(다시 확인) · ready(지금 API로 보낼 수 있는지) · ask(보낼 때 묻는 창) · hint(입력칸 아래 안내) · lead(빈 화면 안내) · run(답 받기 시작) · busy(API가 답하는 요청인지) · effort(API로 보낼 때 실제로 쓸 노력) · ERR(오류 문구)
   대화만 된다. 관리자 계정에서만 켜지고, 서버가 이 기능을 모르거나 키가 없으면 아무것도 바꾸지 않는다(예전처럼 PC를 기다림) */
window.RcApi = (function () {
  "use strict";
  var info = null, at = 0, asking = false, owner = "";
  function money(n) { return "$" + (Math.round(n * 100) / 100).toFixed(2); }
  function usable() { return !!(info && info.key); }
  function capped() { return usable() && info.used >= info.cap - 0.01; }
  return {
    ERR: { api_off: "서버에 API 키가 없어 PC 없이 답할 수 없어요.", api_model: "이 모델은 PC 없이 쓸 수 없어요. 다른 모델을 골라 주세요.", api_effort: "PC 없이는 노력을 high까지만 쓸 수 있어요.", api_no_allow: "위험 명령 허용은 PC가 켜져 있을 때만 쓸 수 있어요.",
      api_thread_busy: "이 대화에서 답하는 중인 요청이 있어요. 끝난 뒤 보내 주세요.", api_busy: "API가 답하는 중인 요청이 이미 2개 있어요. 끝난 뒤 보내 주세요." },
    // 1분에 한 번까지만 묻는다(force: 답이 끝나 쓴 돈이 바뀌었을 때)
    refresh: function (api, user, off, force, done) {
      if (owner !== user.id) { owner = user.id; info = null; at = 0; }
      if (!off || user.role !== "admin" || asking || (!force && Date.now() - at < 60000)) return;
      asking = true; at = Date.now();
      api({ action: "rcApiReady" }).then(function (r) { asking = false; if (owner !== user.id) return; if (r.ok) info = r; else if (r.error !== "network" && r.error !== "timeout") info = null; done(); });
    },
    ready: function () { return usable() && !capped(); },
    // 처음 초점은 맨 위(돈 안 드는 쪽): 보내기 Enter 가 한 번 더 눌려도 API 로 가지 않게
    ask: function (effort) {
      return { title: "PC가 꺼져 있어요. 어떻게 할까요?", text: "API 답은 유료예요(오늘 " + money(info.used) + " / $" + info.cap + "). 대화만 되고 PC 파일과 명령은 못 써요." + (this.effort(effort) !== effort ? " 노력은 high까지만 돼요." : ""),
        choices: [{ icon: "monitor", label: "PC가 켜지면 실행", value: "pc" }, { icon: "send", label: "API로 지금 답받기 (유료)", value: "api" }], cancel: "보내지 않기" };
    },
    busy: function (x) { return x.status === "running" && !!x.info && x.info.via === "api"; },
    // 서버 effort.js 의 API_EFFORTS 와 같게: xhigh·max 는 PC 에서만
    effort: function (v) { return v === "xhigh" || v === "max" ? "high" : v; },
    // 안내를 그렸으면 true. 그릴 게 없으면 원래 안내
    hint: function (h) {
      if (!usable()) return false;
      if (capped()) { h.textContent = "PC가 꺼져 있고 오늘 API 상한 $" + info.cap + "도 다 썼어요. 보내 두면 PC가 켜질 때 실행돼요."; h.classList.add("api"); return true; }
      h.textContent = "PC가 꺼져 있어요. 보낼 때 API로 답받을지(유료) 물어봐요. 오늘 " + money(info.used) + " / $" + info.cap; h.title = ""; h.classList.add("api");
      return true;
    },
    lead: "PC가 꺼져 있어요. 보내면 PC가 켜질 때 실행할지, 유료 API로 지금 답받을지 물어봐요. API는 대화만 되고 PC 파일이나 명령은 못 써요.",
    // 답 받기는 긴 요청이라 기다리지 않는다. 도중에 끊겨도 서버가 1분 안에 이어받는다
    run: function (api, id, done) { api({ action: "rcApiRun", id: id }, 320000).then(function () { at = 0; done(); }); }
  };
})();

const labels = {
  ru: {
    loading: "Загрузка",
    close: "Закрыть",
    navigation: "Навигация",
    sections: "Разделы панели.",
    toggle: "Переключить боковую панель",
  },
  en: {
    loading: "Loading",
    close: "Close",
    navigation: "Navigation",
    sections: "Console sections.",
    toggle: "Toggle sidebar",
  },
  zh: {
    loading: "加载中",
    close: "关闭",
    navigation: "导航",
    sections: "控制台页面。",
    toggle: "切换侧边栏",
  },
}

export function uiLabel(key: keyof typeof labels.ru) {
  const language =
    typeof document === "undefined" ? "en" : document.documentElement.lang
  return labels[language === "zh" || language === "ru" ? language : "en"][key]
}

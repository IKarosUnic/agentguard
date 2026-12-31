export class AssistantMount {
  static DIALOGS = {
    place_order: {
      title: "Place this order?",
      sentence: "We will submit your demo order.",
      confirm: "Place order",
      decline: "Don't order",
    },
  };
  static reviewDetails(action, args) {
    return { action, version: args.expectedVersion };
  }
  static async review(items) {
    if (items.length > 1) return false;
    return true;
  }
}

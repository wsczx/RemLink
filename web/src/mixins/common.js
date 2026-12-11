import { getShowFakeDNS } from "@/plugins/auth";

export default {
  data() {
    return { user_edit_dialog: false };
  },
  computed: {
    showFakeDNS() { return getShowFakeDNS(); },
    baseUrl() { return process.env.BASE_URL || '/'; },
  },
  methods: {
    disVisible() { this.user_edit_dialog = false; },
    tableDateFormat(row, column) {
      const value = row[column.property];
      if (!value) return '';
      const d = new Date(value);
      return d.getFullYear() + '-' +
        String(d.getMonth() + 1).padStart(2, '0') + '-' +
        String(d.getDate()).padStart(2, '0') + ' ' +
        String(d.getHours()).padStart(2, '0') + ':' +
        String(d.getMinutes()).padStart(2, '0') + ':' +
        String(d.getSeconds()).padStart(2, '0');
    },
  },
};

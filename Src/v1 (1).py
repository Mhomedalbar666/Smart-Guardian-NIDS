import streamlit as st
import joblib
import pandas as pd
import plotly.express as px

# ==============================
# إعداد الصفحة
st.set_page_config(page_title="IDS Dashboard – Random Forest", layout="wide")
st.title("🔐 نظام كشف التسلل الشبكي (IDS)")
st.markdown("🛡️ أدخل خصائص الاتصال الشبكي أو ارفع ملف للتوقع التلقائي لكل الحركات المشبوهة.")

# ==============================
# تحميل النموذج
MODEL_PATH = "random_forest_model.pkl"
try:
    rf_model = joblib.load(MODEL_PATH)
    st.success("✔ تم تحميل النموذج بنجاح")
except Exception as e:
    st.error(f"فشل تحميل النموذج: {e}")
    st.stop()

model_features = rf_model.feature_names_in_

# ==============================
# Sidebar: إدخال القيم
st.sidebar.header("📥 إدخال خصائص الاتصال")

# --- mapping أسماء الأعمدة بالعربية
arabic_labels = {
    'duration':'⏱️ مدة الاتصال',
    'src_bytes':'📤 البايتات المرسلة',
    'dst_bytes':'📥 البايتات المستقبلة',
    'count':'🔁 عدد الاتصالات السابقة',
    'srv_count':'🔁 اتصالات نفس الخدمة',
    'land':'⚠️ اتصال من نفس المصدر والوجهة',
    'logged_in':'✅ تم تسجيل الدخول',
    'root_shell':'💀 صلاحيات root',
    'su_attempted':'⚡ محاولة SU',
    'is_host_login':'🏠 دخول مضيف',
    'is_guest_login':'👤 دخول ضيف',
    'wrong_fragment':'🧩 حزم خاطئة',
    'urgent':'🚨 حزم عاجلة',
    'hot':'🔥 أحداث hot',
    'num_failed_logins':'❌ محاولات تسجيل فاشلة',
    'num_compromised':'☠️ عدد الملفات المخترقة',
    'num_root':'👑 عدد root',
    'num_file_creations':'📝 عدد الملفات المنشأة',
    'num_shells':'💻 عدد الشل',
    'num_access_files':'🔑 الوصول إلى الملفات',
    'num_outbound_cmds':'📡 أوامر خارجية',
    'serror_rate':'📛 نسبة SYN خطأ',
    'srv_serror_rate':'📛 نسبة SYN للخدمة',
    'rerror_rate':'❌ نسبة REJ',
    'srv_rerror_rate':'❌ نسبة REJ للخدمة',
    'same_srv_rate':'♻️ نسبة نفس الخدمة',
    'diff_srv_rate':'🔀 نسبة خدمات مختلفة',
    'srv_diff_host_rate':'🌐 نسبة خدمة مختلفة لكل مضيف',
    'dst_host_same_srv_rate':'🖥️ نفس خدمة للمضيف الهدف',
    'dst_host_diff_srv_rate':'🖥️ خدمة مختلفة للمضيف الهدف',
    'dst_host_same_src_port_rate':'🔌 نفس المنفذ المصدر للمضيف الهدف',
    'dst_host_srv_diff_host_rate':'🌐 خدمة مختلفة لكل مضيف الهدف',
    'dst_host_serror_rate':'📛 SYN خطأ للمضيف الهدف',
    'dst_host_srv_serror_rate':'📛 SYN خطأ للخدمة على المضيف',
    'dst_host_rerror_rate':'❌ REJ خطأ للمضيف الهدف',
    'dst_host_srv_rerror_rate':'❌ REJ خطأ للخدمة على المضيف'
}

# ==============================
# Sidebar: إدخال يدوي أو رفع ملف
option = st.sidebar.radio("طريقة الإدخال:", ["يدوي","رفع ملف CSV"])
uploaded_file = None
if option == "رفع ملف CSV":
    uploaded_file = st.sidebar.file_uploader("اختر ملف CSV للتوقع", type=["csv"])
else:
    st.sidebar.markdown("📝 أدخل القيم يدوياً لكل الاتصال")

def get_user_input():
    user_input = {}
    if uploaded_file is None:
        for col in model_features:
            if col.startswith("protocol_type") or col.startswith("service") or col.startswith("flag"):
                continue
            label = arabic_labels.get(col, col)
            if col in ['land','logged_in','root_shell','su_attempted','is_host_login','is_guest_login']:
                user_input[col] = st.sidebar.selectbox(label,[0,1], index=0)
            elif col in [
                'duration','src_bytes','dst_bytes','count','srv_count',
                'wrong_fragment','urgent','hot','num_failed_logins','num_compromised',
                'num_root','num_file_creations','num_shells','num_access_files','num_outbound_cmds',
                'dst_host_count','dst_host_srv_count'
            ]:
                user_input[col] = st.sidebar.number_input(label, min_value=0, value=0)
            else:
                user_input[col] = st.sidebar.slider(label,0.0,1.0,0.0)
    return user_input

user_input = get_user_input()

protocol_selected = st.sidebar.selectbox("⚡ نوع البروتوكول", ['tcp','udp','icmp'])
service_selected = st.sidebar.selectbox("🔧 نوع الخدمة", [
    'http','ftp','ftp_data','smtp','domain_u','eco_i','telnet',
    'finger','auth','private','other','IRC'
])
flag_selected = st.sidebar.selectbox("🚩 حالة الاتصال", [
    'SF','S0','REJ','RSTR','RSTO','RSTOS0','SH','S1','S2','S3','OTH'
])

# ==============================
# قاموس نصائح الأمان لكل فئة
security_tips = {
    "Normal": [
        "الاتصال طبيعي، لا حاجة لاتخاذ أي إجراء.",
        "رصد دوري كافٍ لمراقبة أي نشاط غير متوقع.",
        "تأكد من تحديث أنظمة الكشف والحماية بانتظام."
    ],
    "DoS": [
        "هجوم حجب الخدمة (DoS) محتمل!",
        "عزل الاتصال فورًا ومنع IP المصدر إذا أمكن.",
        "مراجعة سجلات الجدار الناري وسيرفرات الشبكة.",
        "تنشيط قواعد حماية ضد هجمات DoS على أجهزة الشبكة."
    ],
    "Probe": [
        "محاولة استطلاع (Probe) تم اكتشافها.",
        "التحقق من المنافذ المفتوحة ووجود أي نشاط غير مصرح به.",
        "تفعيل المراقبة لتحديد المصدر ومنع النشاط المتكرر.",
        "قد تكون هذه مرحلة استكشاف لهجوم أكبر، راقب الشبكة بدقة."
    ],
    "R2L": [
        "هجوم R2L (Remote to Local) - اختراق محتمل من بعيد.",
        "تغيير كلمات المرور للحسابات المستهدفة.",
        "التحقق من محاولات الدخول الفاشلة ومراجعة سجلات المستخدمين.",
        "منع الوصول الخارجي إلى الأنظمة الحساسة قدر الإمكان."
    ],
    "U2R": [
        "هجوم U2R (User to Root) - تصعيد صلاحيات داخلي محتمل!",
        "تحقق من العمليات الجارية وامتيازات المستخدمين.",
        "مراجعة أي تعديلات على ملفات النظام الحساسة.",
        "يمكن اعتبار الاتصال خطر عالي جدًا، يجب العزل الفوري للنظام المتأثر."
    ]
}

# ==============================
# زر التوقع
if st.button("🔍 تنفيذ التوقع"):

    # ==============================
    # تجهيز البيانات
    if uploaded_file:
        df = pd.read_csv(uploaded_file)
        final_input = pd.DataFrame(0,index=range(len(df)), columns=model_features)
        for col in df.columns:
            if col in final_input.columns:
                final_input[col] = df[col]
        for i in range(len(df)):
            proto_col = f"protocol_type_{df.iloc[i].get('protocol_type',protocol_selected)}"
            if proto_col in final_input.columns: final_input.at[i, proto_col] = 1
            serv_col = f"service_{df.iloc[i].get('service',service_selected)}"
            if serv_col in final_input.columns: final_input.at[i, serv_col] = 1
            flag_col = f"flag_{df.iloc[i].get('flag',flag_selected)}"
            if flag_col in final_input.columns: final_input.at[i, flag_col] = 1
        predictions = rf_model.predict(final_input)
        st.success("✅ تم تنفيذ التوقع على جميع الصفوف")
        df['Prediction'] = predictions
        st.dataframe(df)
        csv = df.to_csv(index=False).encode('utf-8')
        st.download_button("💾 تحميل النتائج CSV", data=csv, file_name="predictions.csv", mime="text/csv")
    
    else:
        final_input = pd.DataFrame(0,index=[0], columns=model_features)
        for key,value in user_input.items():
            if key in final_input.columns:
                final_input.at[0,key]=value
        # One-Hot Encoding
        for col_name in [
            f"protocol_type_{protocol_selected}",
            f"service_{service_selected}",
            f"flag_{flag_selected}"
        ]:
            if col_name in final_input.columns:
                final_input.at[0,col_name]=1

        prediction = rf_model.predict(final_input)[0]
        proba = rf_model.predict_proba(final_input)[0]

        # ==============================
        # نظام تحذير أمني ذكي
        classes = rf_model.classes_
        proba_dict = dict(zip(classes, proba))
        attack_probs = {k: v for k, v in proba_dict.items() if k != "Normal"}
        max_attack = max(attack_probs, key=attack_probs.get) if attack_probs else None
        max_attack_prob = attack_probs[max_attack] if max_attack else 0.0

        WARNING_THRESHOLD = 0.30
        DANGER_THRESHOLD = 0.50

        st.subheader("📊 التقييم الأمني النهائي")
        if prediction != "Normal":
            st.error(f"🚨 هجوم مؤكد: **{prediction}**")
            for tip in security_tips.get(prediction, []):
                st.markdown(f"⚠️ {tip}")
        elif max_attack_prob >= DANGER_THRESHOLD:
            st.markdown(
                f"""
                <div style="background-color:#7a0000;padding:20px;
                            border-radius:12px;color:white">
                ⚠️ <b>تحذير أمني خطير</b><br><br>
                الاتصال صُنِّف <b>Normal</b>، لكن النموذج يرصد
                احتمالًا مرتفعًا لهجوم:<br><br>
                🔴 <b>{max_attack}</b><br>
                📈 الاحتمال: <b>{max_attack_prob:.2%}</b><br><br>
                يُنصح بالعزل أو المراقبة الفورية.
                </div>
                """,
                unsafe_allow_html=True
            )
        elif max_attack_prob >= WARNING_THRESHOLD:
            st.warning(
                f"⚠️ اتصال يبدو طبيعيًا، لكن توجد مؤشرات لهجوم "
                f"({max_attack}) بنسبة {max_attack_prob:.2%}"
            )
        else:
            st.success("🟢 اتصال طبيعي وآمن (لا توجد مؤشرات تهديد)")

        # ==============================
        # عرض الاحتمالات
        proba_df = pd.DataFrame({
            'الفئة': rf_model.classes_,
            'الاحتمال': proba
        })
        st.subheader("📈 احتمالات جميع الفئات")
        fig = px.bar(proba_df, x='الفئة', y='الاحتمال', text='الاحتمال',
                     color='الاحتمال', color_continuous_scale='RdYlGn_r', range_y=[0,1])
        st.plotly_chart(fig, use_container_width=True)

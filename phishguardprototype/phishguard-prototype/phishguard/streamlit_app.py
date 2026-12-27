"""Optional Streamlit front end (matches the report's stack). Run: streamlit run streamlit_app.py"""
import streamlit as st
import predict

st.set_page_config(page_title='PhishGuard AI')
st.title('PhishGuard AI')
mode = st.radio('Check a', ['URL', 'Message'], horizontal=True)
text = st.text_area('Paste here') if mode == 'Message' else st.text_input('Paste a URL')
if st.button('Scan') and text.strip():
    r = predict.scan(text, 'msg' if mode == 'Message' else 'url')
    if 'error' in r:
        st.error(r['error'])
    else:
        phish = r['p'] >= .5
        (st.error if phish else st.success)(f"{'Phishing' if phish else 'Safe'}  ({(r['p'] if phish else 1 - r['p']) * 100:.0f}% confidence, {r['ms']} ms)")
        for x in r['reasons']:
            st.write(('⚠ ' if x['bad'] else '✔ ') + x['text'])

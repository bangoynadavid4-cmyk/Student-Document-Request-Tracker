import 'dart:async';
import 'dart:convert';
import 'dart:html' as html;

import 'package:flutter/material.dart';

const documents = [
  'Certificate of Enrollment',
  'Certificate of Grades (COG)',
  'Transcript of Records (TOR)',
  'Certificate of Good Moral Character',
  'Certified Copy',
  'Other (describe below)',
];
const trackingSteps = [
  'Submitted', 'Payment review', 'Validated', 'Processing', 'Released', 'Acknowledged'
];

void main() => runApp(MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'Student Document Request Tracker',
      theme: ThemeData(
          colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xff17635b)),
          useMaterial3: true),
      home: const Tracker(),
    ));

class Tracker extends StatefulWidget {
  const Tracker({super.key});
  @override
  State<Tracker> createState() => _TrackerState();
}

class _TrackerState extends State<Tracker> {
  String actor = '',
      role = '',
      document = documents.first,
      token = '',
      message = '';
  bool busy = false, failed = false;
  final payment = TextEditingController();
  final details = TextEditingController();
  Map<String, dynamic> data = {};
  final username = TextEditingController();
  final password = TextEditingController();
  int? editing;
  bool get student => role == 'student';
  void clearSession() {
    html.window.sessionStorage.remove('tracker-session');
    token = '';
    role = '';
    actor = '';
    data = {};
    editing = null;
    payment.clear();
    details.clear();
    password.clear();
    username.clear();
    document = documents.first;
  }

  @override
  void initState() {
    super.initState();
    token = html.window.sessionStorage['tracker-session'] ?? '';
    if (token.isNotEmpty) run(() async {});
  }

  @override
  void dispose() {
    username.dispose();
    password.dispose();
    payment.dispose();
    details.dispose();
    super.dispose();
  }

  Future<Map<String, dynamic>> api(String path,
      [Map<String, dynamic>? body]) async {
    final xhr = html.HttpRequest();
    final done = Completer<void>();
    xhr.open(body == null ? 'GET' : 'POST', 'http://127.0.0.1:8092$path');
    xhr.timeout = 6000;
    if (token.isNotEmpty)
      xhr.setRequestHeader('Authorization', 'Bearer $token');
    if (body != null) xhr.setRequestHeader('Content-Type', 'application/json');
    xhr.onLoadEnd.first.then((_) => done.complete());
    xhr.send(body == null ? null : jsonEncode(body));
    await done.future;
    final status = xhr.status ?? 0;
    if (status == 0) throw 'API unavailable. Start the backend and retry.';
    if (status >= 500)
      throw 'Server error ($status). Retry after the backend recovers.';
    final result = jsonDecode(xhr.responseText ?? '{}') as Map<String, dynamic>;
    if (status == 401 && path != '/session') clearSession();
    if (status >= 400) throw '${result['error']} ($status)';
    return result;
  }

  Future<void> run(Future<void> Function() action,
      [String success = '']) async {
    setState(() {
      busy = true;
      message = '';
      failed = false;
    });
    try {
      await action();
      data = await api('/dashboard');
      role = data['role'];
      actor = data['name'];
      message = success;
    } catch (e) {
      message = e.toString();
      failed = true;
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  void login() {
    if (busy) return;
    run(() async {
      final result = await api('/session',
          {'username': username.text.trim(), 'password': password.text});
      token = result['token'];
      role = result['role'];
      actor = result['name'];
      html.window.sessionStorage['tracker-session'] = token;
      password.clear();
    });
  }

  Future<void> logout() async {
    setState(() {
      busy = true;
      message = '';
    });
    try {
      await api('/logout', {});
      clearSession();
    } catch (e) {
      message = e.toString();
      failed = true;
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> returnRequest(Map r) async {
    var reason = '';
    final confirmed = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
                title: Text("Return request #${r['id']}"),
                content: TextField(
                    autofocus: true,
                    maxLength: 240,
                    onChanged: (v) => reason = v,
                    decoration: const InputDecoration(
                        labelText: 'Reason for correction')),
                actions: [
                  TextButton(
                      onPressed: () => Navigator.pop(ctx, false),
                      child: const Text('Cancel')),
                  FilledButton(
                      onPressed: () => Navigator.pop(ctx, true),
                      child: const Text('Return request'))
                ]));
    if (confirmed == true && mounted) {
      await run(() async {
        await api("/requests/${r['id']}/return",
            {'from': r['status'], 'note': reason.trim()});
      }, 'Returned to student.');
    }
  }

  void submit() {
    if (details.text.trim().isEmpty || details.text.trim().length > 500) {
      setState(() {
        failed = true;
        message = 'Describe what you need in 1 to 500 characters.';
      });
      return;
    }
    if (document == 'Certified Copy' &&
        !RegExp(r'^DEMO-[0-9]{4}$').hasMatch(payment.text)) {
      setState(() {
        failed = true;
        message = 'Enter a fictional payment reference such as DEMO-1234.';
      });
      return;
    }
    final correcting = editing != null;
    run(() async {
      await api(correcting ? '/requests/$editing/resubmit' : '/requests', {
        'document': document,
        'details': details.text.trim(),
        'payment': payment.text,
        if (correcting) 'from': 'Returned'
      });
      editing = null;
      payment.clear();
      details.clear();
    }, correcting ? 'Correction submitted.' : 'Request submitted.');
  }

  String? actionFor(Map r) {
    switch (r['status']) {
      case 'Submitted':
        return !student ? 'Verify request' : null;
      case 'Payment review':
        return !student ? 'Approve reference' : null;
      case 'Validated':
        return !student ? 'Start processing' : null;
      case 'Processing':
        return !student ? 'Release document' : null;
      case 'Released':
        return actor == r['owner'] ? 'Acknowledge receipt' : null;
      default:
        return null;
    }
  }

  Widget section(String title, List<Widget> children) => Card(
        margin: const EdgeInsets.only(bottom: 16),
        elevation: 0,
        color: Colors.white,
        child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(title, style: Theme.of(context).textTheme.titleLarge),
                const SizedBox(height: 14),
                ...children
              ],
            )),
      );

  Widget picker(String label, List<String> values, String value,
          void Function(String) change) =>
      DropdownButtonFormField<String>(
          value: value,
          isExpanded: true,
          decoration: InputDecoration(
              labelText: label, border: const OutlineInputBorder()),
          items: values
              .map((v) => DropdownMenuItem(value: v, child: Text(v)))
              .toList(),
          onChanged: busy
              ? null
              : (v) {
                  if (v != null) change(v);
                });

  @override
  Widget build(BuildContext context) {
    if (token.isEmpty || role.isEmpty) {
      return Scaffold(
          backgroundColor: const Color(0xffedf3f1),
          body: Center(
              child: SingleChildScrollView(
                  padding: const EdgeInsets.all(20),
                  child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 430),
                      child: section('Student Document Request Tracker', [
                        const Text('Sign in to your student or staff account.'),
                        const SizedBox(height: 20),
                        TextField(
                            controller: username,
                            decoration: const InputDecoration(
                                labelText: 'Username',
                                border: OutlineInputBorder())),
                        const SizedBox(height: 12),
                        TextField(
                            controller: password,
                            obscureText: true,
                            onSubmitted: (_) => login(),
                            decoration: const InputDecoration(
                                labelText: 'Password',
                                border: OutlineInputBorder())),
                        const SizedBox(height: 14),
                        if (busy) const LinearProgressIndicator(),
                        if (message.isNotEmpty)
                          Text(message,
                              style: TextStyle(color: Colors.red.shade900)),
                        FilledButton(
                            onPressed: busy ? null : login,
                            child: const Text('Sign in')),
                      ])))));
    }
    final rows = data['requests'] as List? ?? [];
    final inbox = data['inbox'] as List? ?? [];
    final manual = data['manual'] as List? ?? [];
    final width = MediaQuery.sizeOf(context).width;
    final form = Column(children: [
      section(student ? 'Student workspace' : 'Staff workspace', [
        Text('Signed in as $actor'),
        TextButton(
            onPressed: busy ? null : logout, child: const Text('Sign out')),
        const SizedBox(height: 8),
        OutlinedButton(
            onPressed: busy ? null : () => run(() async {}, 'Queue refreshed.'),
            child: const Text('Refresh')),
      ]),
      if (student)
        section(editing == null ? 'New request' : 'Correct request #$editing', [
          picker('Document', documents, document,
              (s) => setState(() => document = s)),
          const SizedBox(height: 12),
          TextField(
              controller: details,
              maxLines: 3,
              maxLength: 500,
              decoration: const InputDecoration(
                  labelText: 'What do you need?',
                  hintText: 'Describe the document, purpose, or any special instructions',
                  border: OutlineInputBorder())),
          if (document == 'Certified Copy')
            Padding(
                padding: const EdgeInsets.only(top: 12),
                child: TextField(
                    controller: payment,
                    decoration: const InputDecoration(
                        labelText: 'Demo payment reference',
                        hintText: 'DEMO-1234',
                        border: OutlineInputBorder()))),
          const SizedBox(height: 12),
          FilledButton(
              onPressed: busy || token.isEmpty ? null : submit,
              child: Text(
                  editing == null ? 'Submit request' : 'Resubmit correction')),
          if (editing != null)
            TextButton(
                onPressed: busy
                    ? null
                    : () => setState(() {
                          editing = null;
                          payment.clear();
                          details.clear();
                          document = documents.first;
                        }),
                child: const Text('Cancel correction')),
        ]),
    ]);
    final queue = Column(children: [
      section(student ? 'Track my requests' : 'Staff request queue', [
        if (rows.isEmpty)
          Text(data.isEmpty ? 'Waiting for the API.' : 'No requests yet.'),
        for (final r in rows)
          Padding(
              padding: const EdgeInsets.symmetric(vertical: 6),
              child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text("#${r['id']}   ${r['document']}",
                        style: const TextStyle(fontWeight: FontWeight.bold)),
                    Text("${r['owner']}  ·  ${r['status']}"),
                    if ((r['details'] ?? '').toString().isNotEmpty)
                      Text("Requested: ${r['details']}"),
                    if (student)
                      Padding(
                          padding: const EdgeInsets.symmetric(vertical: 8),
                          child: Text(
                              r['status'] == 'Returned'
                                  ? 'Tracking: Returned for correction'
                                  : 'Tracking: ${trackingSteps.take(trackingSteps.indexOf(r['status']) + 1).where((step) => step != 'Payment review' || r['payment'] != '').join(' → ')}',
                              style: TextStyle(color: Colors.teal.shade900))),
                    if (r['payment'] != '') Text("Reference: ${r['payment']}"),
                    if (r['status'] == 'Returned')
                      Text("Correction needed: ${r['history'].last['note']}"),
                    if (student && r['status'] == 'Returned')
                      TextButton(
                          onPressed: busy
                              ? null
                              : () => setState(() {
                                    editing = r['id'];
                                    document = r['document'];
                                    payment.text = r['payment'];
                                    details.text = r['details'] ?? '';
                                    message =
                                        'Edit the request form and resubmit.';
                                    failed = false;
                                  }),
                          child: const Text('Edit correction')),
                    if (!student &&
                        ['Submitted', 'Payment review'].contains(r['status']))
                      TextButton(
                          onPressed: busy ? null : () => returnRequest(r),
                          child: const Text('Return for correction')),
                    if (actionFor(r) != null)
                      TextButton(
                          onPressed: busy
                              ? null
                              : () => run(() async {
                                    await api("/requests/${r['id']}/advance",
                                        {'from': r['status']});
                                  }, 'Status updated.'),
                          child: Text(actionFor(r)!)),
                    ExpansionTile(
                        key: PageStorageKey(r['id']),
                        tilePadding: EdgeInsets.zero,
                        title: const Text('Request history'),
                        children: [
                          for (final h in r['history'])
                            ListTile(
                                title: Text("${h['status']} · ${h['actor']}"),
                                subtitle: Text(
                                    "${DateTime.fromMillisecondsSinceEpoch(h['stamp'] * 1000).toLocal().toString().split('.').first}  ${h['note']}")),
                          if ((r['history'] as List).isEmpty)
                            const Text(
                                'Earlier version did not record decision history.')
                        ]),
                    const Divider(),
                  ])),
      ]),
      section('Notifications', [
        if (inbox.isEmpty) const Text('No notifications yet.'),
        for (final item in inbox) Text(item as String)
      ]),
      if (!student)
        section('Manual review', [
          if (manual.isEmpty)
            const Text('No delivery failures awaiting action.'),
          for (final j in manual)
            ListTile(
                title: Text(j['message']),
                subtitle: const Text('Follow up offline, then close the case.'),
                trailing: TextButton(
                    onPressed: busy
                        ? null
                        : () => run(() async {
                              await api("/jobs/${j['id']}/resolve", {});
                            }, 'Case closed.'),
                    child: const Text('Close case'))),
        ]),
    ]);
    return Scaffold(
        backgroundColor: const Color(0xffedf3f1),
        body: SafeArea(
            child: Center(
                child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 1040),
                    child: ListView(
                        padding: EdgeInsets.all(width < 600 ? 16 : 32),
                        children: [
                          const Text('RECORDS OFFICE',
                              style: TextStyle(
                                  letterSpacing: 2,
                                  fontWeight: FontWeight.bold,
                                  color: Color(0xff17635b))),
                          const SizedBox(height: 6),
                          Text('Student Document Request Tracker',
                              style:
                                  Theme.of(context).textTheme.headlineMedium),
                          const SizedBox(height: 20),
                          if (busy) const LinearProgressIndicator(),
                          if (message.isNotEmpty)
                            Padding(
                                padding: const EdgeInsets.only(bottom: 12),
                                child: Text(message,
                                    style: TextStyle(
                                        color: failed
                                            ? Colors.red.shade900
                                            : Colors.teal.shade900))),
                          if (width >= 760)
                            Row(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Expanded(flex: 2, child: form),
                                  const SizedBox(width: 16),
                                  Expanded(flex: 3, child: queue)
                                ])
                          else ...[form, queue],
                        ])))));
  }
}
